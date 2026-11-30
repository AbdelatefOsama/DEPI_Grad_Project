# Connectivity hub (FR-07, FR-09..FR-12): shared-services, partner and simulated on-prem VPCs,
# Transit Gateway with segmented route tables, Site-to-Site VPN to strongSwan, PrivateLink,
# VPC peering and Client VPN.

terraform {
  required_providers {
    aws    = { source = "hashicorp/aws" }
    random = { source = "hashicorp/random" }
    tls    = { source = "hashicorp/tls" }
  }
}

locals {
  azs        = slice(var.azs, 0, 2)
  enable_vpn = var.enable_transit_gateway && var.vpn_mode == "aws"
  sw_vpn     = var.vpn_mode == "strongswan"
  cgw        = local.enable_vpn || local.sw_vpn
  psk_count  = local.enable_vpn ? 2 : local.sw_vpn ? 1 : 0
  peer_count = local.enable_vpn ? 2 : local.sw_vpn ? 1 : 0
  cgw_peers = concat(
    flatten([for v in aws_vpn_connection.this : [v.tunnel1_address, v.tunnel2_address]]),
    [for e in aws_eip.awsgw : e.public_ip],
  )
  peer_workload_shared = !var.enable_transit_gateway && var.enable_vpc_peering
}

data "aws_region" "current" {}

data "aws_ssm_parameter" "al2023" {
  name = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
}

data "aws_ssm_parameter" "ubuntu" {
  name = "/aws/service/canonical/ubuntu/server/24.04/stable/current/amd64/hvm/ebs-gp3/ami-id"
}

# ======================================================================= Shared-services VPC
resource "aws_vpc" "shared" {
  cidr_block           = var.shared_cidr
  enable_dns_support   = true
  enable_dns_hostnames = true
  tags                 = { Name = "shared-vpc" }
}

resource "aws_default_security_group" "shared" {
  vpc_id = aws_vpc.shared.id
  tags   = { Name = "default (locked by Terraform)" }
}

resource "aws_subnet" "shared" {
  count             = 2
  vpc_id            = aws_vpc.shared.id
  cidr_block        = cidrsubnet(var.shared_cidr, 8, count.index + 1)
  availability_zone = local.azs[count.index]
  tags              = { Name = "shared-${count.index == 0 ? "a" : "b"}" }
}

resource "aws_route_table" "shared" {
  vpc_id = aws_vpc.shared.id
  tags   = { Name = "shared-rt" }
}

resource "aws_route_table_association" "shared" {
  count          = 2
  subnet_id      = aws_subnet.shared[count.index].id
  route_table_id = aws_route_table.shared.id
}

resource "aws_flow_log" "shared" {
  vpc_id                   = aws_vpc.shared.id
  traffic_type             = "ALL"
  log_destination_type     = "s3"
  log_destination          = var.flow_logs_bucket_arn
  max_aggregation_interval = 60
  tags                     = { Name = "shared-vpc-flow-logs" }
}

resource "aws_security_group" "shared_api" {
  name        = "shared-api-sg"
  description = "Internal API: reached through the NLB (PrivateLink) and the Transit Gateway"
  vpc_id      = aws_vpc.shared.id
  tags        = { Name = "shared-api-sg" }
}

resource "aws_vpc_security_group_ingress_rule" "shared_api" {
  for_each          = toset([var.shared_cidr, var.workload_cidr])
  security_group_id = aws_security_group.shared_api.id
  description       = "API port from the NLB and the workload VPC"
  cidr_ipv4         = each.value
  ip_protocol       = "tcp"
  from_port         = 8080
  to_port           = 8080
}

resource "aws_vpc_security_group_ingress_rule" "shared_api_icmp" {
  for_each          = toset([var.workload_cidr, var.partner_cidr])
  security_group_id = aws_security_group.shared_api.id
  description       = "Ping for connectivity tests (TGW, peering)"
  cidr_ipv4         = each.value
  ip_protocol       = "icmp"
  from_port         = -1
  to_port           = -1
}

resource "aws_instance" "shared_api" {
  count                  = var.enable_test_instances ? 1 : 0
  ami                    = data.aws_ssm_parameter.al2023.value
  instance_type          = "t3.micro"
  subnet_id              = aws_subnet.shared[0].id
  vpc_security_group_ids = [aws_security_group.shared_api.id]
  user_data              = file("${path.module}/files/internal-api.sh")

  metadata_options {
    http_tokens   = "required"
    http_endpoint = "enabled"
  }

  root_block_device {
    volume_size = 8
    volume_type = "gp3"
    encrypted   = true
  }

  tags = { Name = "shared-internal-api" }
}

# ---------------------------------------------------------------- PrivateLink provider (FR-09)
resource "aws_lb" "shared" {
  count              = var.enable_privatelink ? 1 : 0
  name               = "${var.name_prefix}-shared-nlb"
  load_balancer_type = "network"
  internal           = true
  subnets            = aws_subnet.shared[*].id
}

resource "aws_lb_target_group" "shared" {
  count       = var.enable_privatelink ? 1 : 0
  name        = "${var.name_prefix}-shared-api"
  port        = 8080
  protocol    = "TCP"
  vpc_id      = aws_vpc.shared.id
  target_type = "instance"

  health_check {
    protocol = "TCP"
    port     = "8080"
  }
}

resource "aws_lb_target_group_attachment" "shared" {
  count            = var.enable_privatelink && var.enable_test_instances ? 1 : 0
  target_group_arn = aws_lb_target_group.shared[0].arn
  target_id        = aws_instance.shared_api[0].id
  port             = 8080
}

resource "aws_lb_listener" "shared" {
  count             = var.enable_privatelink ? 1 : 0
  load_balancer_arn = aws_lb.shared[0].arn
  port              = 80
  protocol          = "TCP"

  default_action {
    type             = "forward"
    target_group_arn = aws_lb_target_group.shared[0].arn
  }
}

resource "aws_vpc_endpoint_service" "shared" {
  count                      = var.enable_privatelink ? 1 : 0
  acceptance_required        = false
  network_load_balancer_arns = [aws_lb.shared[0].arn]
  allowed_principals         = ["arn:aws:iam::${var.account_id}:root"]
  tags                       = { Name = "${var.name_prefix}-internal-api" }
}

# ======================================================================= Partner VPC
resource "aws_vpc" "partner" {
  cidr_block           = var.partner_cidr
  enable_dns_support   = true
  enable_dns_hostnames = true
  tags                 = { Name = "partner-vpc" }
}

resource "aws_default_security_group" "partner" {
  vpc_id = aws_vpc.partner.id
  tags   = { Name = "default (locked by Terraform)" }
}

resource "aws_internet_gateway" "partner" {
  vpc_id = aws_vpc.partner.id
  tags   = { Name = "partner-igw" }
}

resource "aws_subnet" "partner_public" {
  vpc_id            = aws_vpc.partner.id
  cidr_block        = cidrsubnet(var.partner_cidr, 8, 0)
  availability_zone = local.azs[0]
  tags              = { Name = "partner-public-a" }
}

resource "aws_subnet" "partner_private" {
  vpc_id            = aws_vpc.partner.id
  cidr_block        = cidrsubnet(var.partner_cidr, 8, 1)
  availability_zone = local.azs[0]
  tags              = { Name = "partner-private-a" }
}

resource "aws_route_table" "partner_public" {
  vpc_id = aws_vpc.partner.id
  tags   = { Name = "partner-public-rt" }
}

resource "aws_route" "partner_internet" {
  route_table_id         = aws_route_table.partner_public.id
  destination_cidr_block = "0.0.0.0/0"
  gateway_id             = aws_internet_gateway.partner.id
}

resource "aws_route_table_association" "partner_public" {
  subnet_id      = aws_subnet.partner_public.id
  route_table_id = aws_route_table.partner_public.id
}

resource "aws_route_table" "partner_private" {
  vpc_id = aws_vpc.partner.id
  tags   = { Name = "partner-private-rt" }
}

resource "aws_route_table_association" "partner_private" {
  subnet_id      = aws_subnet.partner_private.id
  route_table_id = aws_route_table.partner_private.id
}

resource "aws_flow_log" "partner" {
  vpc_id                   = aws_vpc.partner.id
  traffic_type             = "ALL"
  log_destination_type     = "s3"
  log_destination          = var.flow_logs_bucket_arn
  max_aggregation_interval = 60
  tags                     = { Name = "partner-vpc-flow-logs" }
}

resource "aws_security_group" "partner_client" {
  name        = "partner-client-sg"
  description = "Partner test client: no inbound"
  vpc_id      = aws_vpc.partner.id
  tags        = { Name = "partner-client-sg" }
}

resource "aws_vpc_security_group_egress_rule" "partner_client_https" {
  security_group_id = aws_security_group.partner_client.id
  description       = "Session Manager and packages"
  cidr_ipv4         = "0.0.0.0/0"
  ip_protocol       = "tcp"
  from_port         = 443
  to_port           = 443
}

resource "aws_vpc_security_group_egress_rule" "partner_client_endpoint" {
  security_group_id = aws_security_group.partner_client.id
  description       = "PrivateLink interface endpoint"
  cidr_ipv4         = var.partner_cidr
  ip_protocol       = "tcp"
  from_port         = 80
  to_port           = 80
}

resource "aws_vpc_security_group_egress_rule" "partner_client_peering" {
  security_group_id = aws_security_group.partner_client.id
  description       = "Ping across the VPC peering (lab test only)"
  cidr_ipv4         = var.shared_cidr
  ip_protocol       = "icmp"
  from_port         = -1
  to_port           = -1
}

resource "aws_instance" "partner_client" {
  count                       = var.enable_test_instances ? 1 : 0
  ami                         = data.aws_ssm_parameter.al2023.value
  instance_type               = "t3.micro"
  subnet_id                   = aws_subnet.partner_public.id
  associate_public_ip_address = true
  vpc_security_group_ids      = [aws_security_group.partner_client.id]
  iam_instance_profile        = var.instance_profile_name

  metadata_options {
    http_tokens   = "required"
    http_endpoint = "enabled"
  }

  root_block_device {
    volume_size = 8
    volume_type = "gp3"
    encrypted   = true
  }

  tags       = { Name = "partner-client" }
  depends_on = [aws_route.partner_internet]
}

# ---------------------------------------------------------------- PrivateLink consumer
resource "aws_security_group" "partner_endpoint" {
  count       = var.enable_privatelink ? 1 : 0
  name        = "partner-endpoint-sg"
  description = "Interface endpoint to the NileTech internal API"
  vpc_id      = aws_vpc.partner.id
  tags        = { Name = "partner-endpoint-sg" }
}

resource "aws_vpc_security_group_ingress_rule" "partner_endpoint" {
  count             = var.enable_privatelink ? 1 : 0
  security_group_id = aws_security_group.partner_endpoint[0].id
  cidr_ipv4         = var.partner_cidr
  ip_protocol       = "tcp"
  from_port         = 80
  to_port           = 80
}

resource "aws_vpc_endpoint" "partner_api" {
  count              = var.enable_privatelink ? 1 : 0
  vpc_id             = aws_vpc.partner.id
  service_name       = aws_vpc_endpoint_service.shared[0].service_name
  vpc_endpoint_type  = "Interface"
  subnet_ids         = [aws_subnet.partner_private.id]
  security_group_ids = [aws_security_group.partner_endpoint[0].id]
  tags               = { Name = "partner-to-internal-api" }
}

# ---------------------------------------------------------------- VPC peering lab (FR-07)
resource "aws_vpc_peering_connection" "partner_shared" {
  count       = var.enable_vpc_peering ? 1 : 0
  vpc_id      = aws_vpc.partner.id
  peer_vpc_id = aws_vpc.shared.id
  auto_accept = true
  tags        = { Name = "partner-to-shared" }
}

resource "aws_route" "partner_to_shared" {
  count                     = var.enable_vpc_peering ? 1 : 0
  route_table_id            = aws_route_table.partner_public.id
  destination_cidr_block    = var.shared_cidr
  vpc_peering_connection_id = aws_vpc_peering_connection.partner_shared[0].id
}

resource "aws_route" "shared_to_partner" {
  count                     = var.enable_vpc_peering ? 1 : 0
  route_table_id            = aws_route_table.shared.id
  destination_cidr_block    = aws_subnet.partner_public.cidr_block
  vpc_peering_connection_id = aws_vpc_peering_connection.partner_shared[0].id
}

# ======================================================================= Simulated on-premises VPC
resource "aws_vpc" "onprem" {
  cidr_block           = var.onprem_cidr
  enable_dns_support   = true
  enable_dns_hostnames = true
  tags                 = { Name = "onprem-vpc" }
}

resource "aws_default_security_group" "onprem" {
  vpc_id = aws_vpc.onprem.id
  tags   = { Name = "default (locked by Terraform)" }
}

resource "aws_internet_gateway" "onprem" {
  vpc_id = aws_vpc.onprem.id
  tags   = { Name = "onprem-igw" }
}

resource "aws_subnet" "onprem_public" {
  vpc_id            = aws_vpc.onprem.id
  cidr_block        = cidrsubnet(var.onprem_cidr, 8, 0)
  availability_zone = local.azs[0]
  tags              = { Name = "onprem-public" }
}

resource "aws_subnet" "onprem_private" {
  vpc_id            = aws_vpc.onprem.id
  cidr_block        = cidrsubnet(var.onprem_cidr, 8, 1)
  availability_zone = local.azs[0]
  tags              = { Name = "onprem-private" }
}

resource "aws_route_table" "onprem_public" {
  vpc_id = aws_vpc.onprem.id
  tags   = { Name = "onprem-public-rt" }
}

resource "aws_route" "onprem_internet" {
  route_table_id         = aws_route_table.onprem_public.id
  destination_cidr_block = "0.0.0.0/0"
  gateway_id             = aws_internet_gateway.onprem.id
}

resource "aws_route_table_association" "onprem_public" {
  subnet_id      = aws_subnet.onprem_public.id
  route_table_id = aws_route_table.onprem_public.id
}

# The "data-centre LAN" reaches AWS (10.0.0.0/8) and the internet through the strongSwan router.
resource "aws_route_table" "onprem_private" {
  vpc_id = aws_vpc.onprem.id
  tags   = { Name = "onprem-private-rt" }
}

resource "aws_route" "onprem_private_default" {
  count                  = local.cgw ? 1 : 0
  route_table_id         = aws_route_table.onprem_private.id
  destination_cidr_block = "0.0.0.0/0"
  network_interface_id   = aws_network_interface.cgw[0].id
}

resource "aws_route" "onprem_private_aws" {
  count                  = local.cgw ? 1 : 0
  route_table_id         = aws_route_table.onprem_private.id
  destination_cidr_block = "10.0.0.0/8"
  network_interface_id   = aws_network_interface.cgw[0].id
}

resource "aws_route_table_association" "onprem_private" {
  subnet_id      = aws_subnet.onprem_private.id
  route_table_id = aws_route_table.onprem_private.id
}

resource "aws_flow_log" "onprem" {
  vpc_id                   = aws_vpc.onprem.id
  traffic_type             = "ALL"
  log_destination_type     = "s3"
  log_destination          = var.flow_logs_bucket_arn
  max_aggregation_interval = 60
  tags                     = { Name = "onprem-vpc-flow-logs" }
}

resource "aws_security_group" "legacy" {
  name        = "onprem-legacy-sg"
  description = "Legacy data-centre system: HTTP and ping from the AWS workload only"
  vpc_id      = aws_vpc.onprem.id
  tags        = { Name = "onprem-legacy-sg" }
}

resource "aws_vpc_security_group_ingress_rule" "legacy_http" {
  security_group_id = aws_security_group.legacy.id
  cidr_ipv4         = var.workload_cidr
  ip_protocol       = "tcp"
  from_port         = 80
  to_port           = 80
}

resource "aws_vpc_security_group_ingress_rule" "legacy_icmp" {
  security_group_id = aws_security_group.legacy.id
  cidr_ipv4         = var.workload_cidr
  ip_protocol       = "icmp"
  from_port         = -1
  to_port           = -1
}

resource "aws_vpc_security_group_egress_rule" "legacy_https" {
  security_group_id = aws_security_group.legacy.id
  description       = "Session Manager through the on-prem router"
  cidr_ipv4         = "0.0.0.0/0"
  ip_protocol       = "tcp"
  from_port         = 443
  to_port           = 443
}

resource "aws_vpc_security_group_egress_rule" "legacy_to_aws" {
  for_each          = { http = ["tcp", 80], icmp = ["icmp", -1] }
  security_group_id = aws_security_group.legacy.id
  description       = "Connectivity tests to the workload VPC"
  cidr_ipv4         = var.workload_cidr
  ip_protocol       = each.value[0]
  from_port         = each.value[1]
  to_port           = each.value[1]
}

resource "aws_instance" "legacy" {
  count                  = var.enable_test_instances ? 1 : 0
  ami                    = data.aws_ssm_parameter.al2023.value
  instance_type          = "t3.micro"
  subnet_id              = aws_subnet.onprem_private.id
  vpc_security_group_ids = [aws_security_group.legacy.id]
  iam_instance_profile   = var.instance_profile_name
  user_data              = file("${path.module}/files/legacy-server.sh")

  metadata_options {
    http_tokens   = "required"
    http_endpoint = "enabled"
  }

  root_block_device {
    volume_size = 8
    volume_type = "gp3"
    encrypted   = true
  }

  tags = { Name = "onprem-legacy-server" }
}

# ======================================================================= Transit Gateway (FR-10)
resource "aws_ec2_transit_gateway" "this" {
  count                           = var.enable_transit_gateway ? 1 : 0
  description                     = "NileTech hub: workload, shared services and on-prem"
  amazon_side_asn                 = 64512
  default_route_table_association = "disable"
  default_route_table_propagation = "disable"
  dns_support                     = "enable"
  vpn_ecmp_support                = "enable"
  tags                            = { Name = "${var.name_prefix}-tgw" }
}

resource "aws_ec2_transit_gateway_vpc_attachment" "workload" {
  count                                           = var.enable_transit_gateway ? 1 : 0
  transit_gateway_id                              = aws_ec2_transit_gateway.this[0].id
  vpc_id                                          = var.workload_vpc_id
  subnet_ids                                      = var.workload_app_subnet_ids
  transit_gateway_default_route_table_association = false
  transit_gateway_default_route_table_propagation = false
  tags                                            = { Name = "tgw-attach-workload" }
}

resource "aws_ec2_transit_gateway_vpc_attachment" "shared" {
  count                                           = var.enable_transit_gateway ? 1 : 0
  transit_gateway_id                              = aws_ec2_transit_gateway.this[0].id
  vpc_id                                          = aws_vpc.shared.id
  subnet_ids                                      = aws_subnet.shared[*].id
  transit_gateway_default_route_table_association = false
  transit_gateway_default_route_table_propagation = false
  tags                                            = { Name = "tgw-attach-shared" }
}

resource "aws_ec2_transit_gateway_route_table" "this" {
  for_each           = var.enable_transit_gateway ? toset(["workload", "shared", "onprem"]) : toset([])
  transit_gateway_id = aws_ec2_transit_gateway.this[0].id
  tags               = { Name = "tgw-rt-${each.value}" }
}

resource "aws_ec2_transit_gateway_route_table_association" "workload" {
  count                          = var.enable_transit_gateway ? 1 : 0
  transit_gateway_attachment_id  = aws_ec2_transit_gateway_vpc_attachment.workload[0].id
  transit_gateway_route_table_id = aws_ec2_transit_gateway_route_table.this["workload"].id
}

resource "aws_ec2_transit_gateway_route_table_association" "shared" {
  count                          = var.enable_transit_gateway ? 1 : 0
  transit_gateway_attachment_id  = aws_ec2_transit_gateway_vpc_attachment.shared[0].id
  transit_gateway_route_table_id = aws_ec2_transit_gateway_route_table.this["shared"].id
}

# Segmentation: the workload sees shared services and on-prem; shared services and on-prem only see the workload.
resource "aws_ec2_transit_gateway_route_table_propagation" "shared_into_workload" {
  count                          = var.enable_transit_gateway ? 1 : 0
  transit_gateway_attachment_id  = aws_ec2_transit_gateway_vpc_attachment.shared[0].id
  transit_gateway_route_table_id = aws_ec2_transit_gateway_route_table.this["workload"].id
}

resource "aws_ec2_transit_gateway_route_table_propagation" "workload_into_shared" {
  count                          = var.enable_transit_gateway ? 1 : 0
  transit_gateway_attachment_id  = aws_ec2_transit_gateway_vpc_attachment.workload[0].id
  transit_gateway_route_table_id = aws_ec2_transit_gateway_route_table.this["shared"].id
}

resource "aws_ec2_transit_gateway_route_table_propagation" "workload_into_onprem" {
  count                          = var.enable_transit_gateway ? 1 : 0
  transit_gateway_attachment_id  = aws_ec2_transit_gateway_vpc_attachment.workload[0].id
  transit_gateway_route_table_id = aws_ec2_transit_gateway_route_table.this["onprem"].id
}

# VPC route tables towards the hub
resource "aws_route" "workload_to_hub" {
  for_each = var.enable_transit_gateway ? {
    for pair in setproduct(range(length(var.workload_app_route_table_ids)), [var.shared_cidr, var.onprem_cidr]) :
    "${pair[0]}-${pair[1]}" => { rt = var.workload_app_route_table_ids[pair[0]], cidr = pair[1] }
  } : {}
  route_table_id         = each.value.rt
  destination_cidr_block = each.value.cidr
  transit_gateway_id     = aws_ec2_transit_gateway.this[0].id
  depends_on             = [aws_ec2_transit_gateway_vpc_attachment.workload]
}

resource "aws_route" "shared_to_hub" {
  count                  = var.enable_transit_gateway ? 1 : 0
  route_table_id         = aws_route_table.shared.id
  destination_cidr_block = var.workload_cidr
  transit_gateway_id     = aws_ec2_transit_gateway.this[0].id
  depends_on             = [aws_ec2_transit_gateway_vpc_attachment.shared]
}

# Without a Transit Gateway (accounts whose plan blocks it): the workload reaches shared services over a
# VPC peering connection. Peering is not transitive, so the data centre still cannot reach shared services.
resource "aws_vpc_peering_connection" "workload_shared" {
  count       = local.peer_workload_shared ? 1 : 0
  vpc_id      = var.workload_vpc_id
  peer_vpc_id = aws_vpc.shared.id
  auto_accept = true
  tags        = { Name = "workload-to-shared" }
}

resource "aws_route" "workload_to_shared_peering" {
  count                     = local.peer_workload_shared ? length(var.workload_app_route_table_ids) : 0
  route_table_id            = var.workload_app_route_table_ids[count.index]
  destination_cidr_block    = var.shared_cidr
  vpc_peering_connection_id = aws_vpc_peering_connection.workload_shared[0].id
}

resource "aws_route" "shared_to_workload_peering" {
  count                     = local.peer_workload_shared ? 1 : 0
  route_table_id            = aws_route_table.shared.id
  destination_cidr_block    = var.workload_cidr
  vpc_peering_connection_id = aws_vpc_peering_connection.workload_shared[0].id
}

# ======================================================================= Data-centre VPN (FR-11)
# vpn_mode = "aws":        AWS Site-to-Site VPN on the Transit Gateway, two tunnels to the strongSwan router.
# vpn_mode = "strongswan": for accounts whose plan blocks Site-to-Site VPN and Transit Gateway: an IPsec tunnel
#                          between two strongSwan routers (one in the workload VPC, one in the data centre),
#                          same ciphers (IKEv2, AES-256, SHA-256, DH 14), keys in Parameter Store.
resource "random_password" "psk" {
  count   = local.psk_count
  length  = 32
  special = false
}

# Pre-shared keys live in Parameter Store; the routers read them at boot (never in user data).
resource "aws_ssm_parameter" "psk" {
  count = local.psk_count
  name  = local.enable_vpn ? "/${var.name_prefix}/vpn/tunnel${count.index + 1}-psk" : "/${var.name_prefix}/vpn/ipsec-psk"
  type  = "SecureString"
  value = "nt${random_password.psk[count.index].result}"
}

# ---------------------------------------------------------------- Data-centre router (both modes)
resource "aws_security_group" "cgw" {
  count       = local.cgw ? 1 : 0
  name        = "onprem-cgw-sg"
  description = "strongSwan router of the data centre: IPsec from the AWS end(s) only"
  vpc_id      = aws_vpc.onprem.id
  tags        = { Name = "onprem-cgw-sg" }
}

resource "aws_vpc_security_group_ingress_rule" "cgw_ipsec" {
  for_each = local.cgw ? {
    for pair in setproduct(["udp-500", "udp-4500", "esp"], range(local.peer_count)) : "${pair[0]}-${pair[1]}" => { proto = pair[0], peer = pair[1] }
  } : {}
  security_group_id = aws_security_group.cgw[0].id
  description       = "IPsec from AWS end ${each.value.peer + 1}"
  cidr_ipv4         = "${local.cgw_peers[each.value.peer]}/32"
  ip_protocol       = each.value.proto == "esp" ? "50" : "udp"
  from_port         = each.value.proto == "esp" ? null : tonumber(split("-", each.value.proto)[1])
  to_port           = each.value.proto == "esp" ? null : tonumber(split("-", each.value.proto)[1])
}

resource "aws_vpc_security_group_ingress_rule" "cgw_lan" {
  count             = local.cgw ? 1 : 0
  security_group_id = aws_security_group.cgw[0].id
  description       = "Traffic routed by the data-centre LAN"
  cidr_ipv4         = var.onprem_cidr
  ip_protocol       = "-1"
}

resource "aws_vpc_security_group_ingress_rule" "cgw_from_aws" {
  count             = local.sw_vpn ? 1 : 0
  security_group_id = aws_security_group.cgw[0].id
  description       = "Workload traffic arriving through the tunnel"
  cidr_ipv4         = var.workload_cidr
  ip_protocol       = "-1"
}

resource "aws_vpc_security_group_egress_rule" "cgw_all" {
  count             = local.cgw ? 1 : 0
  security_group_id = aws_security_group.cgw[0].id
  description       = "IPsec, routed LAN traffic and package updates"
  cidr_ipv4         = "0.0.0.0/0"
  ip_protocol       = "-1"
}

resource "aws_network_interface" "cgw" {
  count             = local.cgw ? 1 : 0
  subnet_id         = aws_subnet.onprem_public.id
  security_groups   = [aws_security_group.cgw[0].id]
  source_dest_check = false
  tags              = { Name = "onprem-cgw-eni" }
}

resource "aws_eip" "cgw" {
  count             = local.cgw ? 1 : 0
  domain            = "vpc"
  network_interface = aws_network_interface.cgw[0].id
  tags              = { Name = "onprem-cgw" }
  depends_on        = [aws_internet_gateway.onprem]
}

# ---------------------------------------------------------------- AWS Site-to-Site VPN (vpn_mode = "aws")
resource "aws_customer_gateway" "this" {
  count      = local.enable_vpn ? 1 : 0
  bgp_asn    = 65000
  ip_address = aws_eip.cgw[0].public_ip
  type       = "ipsec.1"
  tags       = { Name = "onprem-strongswan" }
}

resource "aws_vpn_connection" "this" {
  count               = local.enable_vpn ? 1 : 0
  customer_gateway_id = aws_customer_gateway.this[0].id
  transit_gateway_id  = aws_ec2_transit_gateway.this[0].id
  type                = "ipsec.1"
  static_routes_only  = true

  tunnel1_preshared_key                = aws_ssm_parameter.psk[0].value
  tunnel1_ike_versions                 = ["ikev2"]
  tunnel1_phase1_encryption_algorithms = ["AES256"]
  tunnel1_phase1_integrity_algorithms  = ["SHA2-256"]
  tunnel1_phase1_dh_group_numbers      = [14]
  tunnel1_phase2_encryption_algorithms = ["AES256"]
  tunnel1_phase2_integrity_algorithms  = ["SHA2-256"]
  tunnel1_phase2_dh_group_numbers      = [14]

  tunnel2_preshared_key                = aws_ssm_parameter.psk[1].value
  tunnel2_ike_versions                 = ["ikev2"]
  tunnel2_phase1_encryption_algorithms = ["AES256"]
  tunnel2_phase1_integrity_algorithms  = ["SHA2-256"]
  tunnel2_phase1_dh_group_numbers      = [14]
  tunnel2_phase2_encryption_algorithms = ["AES256"]
  tunnel2_phase2_integrity_algorithms  = ["SHA2-256"]
  tunnel2_phase2_dh_group_numbers      = [14]

  tags = { Name = "${var.name_prefix}-onprem-vpn" }
}

resource "aws_ec2_transit_gateway_route_table_association" "vpn" {
  count                          = local.enable_vpn ? 1 : 0
  transit_gateway_attachment_id  = aws_vpn_connection.this[0].transit_gateway_attachment_id
  transit_gateway_route_table_id = aws_ec2_transit_gateway_route_table.this["onprem"].id
}

resource "aws_ec2_transit_gateway_route" "onprem" {
  count                          = local.enable_vpn ? 1 : 0
  destination_cidr_block         = var.onprem_cidr
  transit_gateway_attachment_id  = aws_vpn_connection.this[0].transit_gateway_attachment_id
  transit_gateway_route_table_id = aws_ec2_transit_gateway_route_table.this["workload"].id
}

# ---------------------------------------------------------------- Self-managed IPsec gateway in AWS (vpn_mode = "strongswan")
resource "aws_security_group" "awsgw" {
  count       = local.sw_vpn ? 1 : 0
  name        = "vpn-gateway-sg"
  description = "strongSwan VPN gateway of the workload VPC: IPsec from the data centre only"
  vpc_id      = var.workload_vpc_id
  tags        = { Name = "vpn-gateway-sg" }
}

resource "aws_vpc_security_group_ingress_rule" "awsgw_ipsec" {
  for_each          = local.sw_vpn ? { "udp-500" = ["udp", 500], "udp-4500" = ["udp", 4500], "esp" = ["50", null] } : {}
  security_group_id = aws_security_group.awsgw[0].id
  description       = "IPsec from the data-centre router"
  cidr_ipv4         = "${aws_eip.cgw[0].public_ip}/32"
  ip_protocol       = each.value[0]
  from_port         = each.value[1]
  to_port           = each.value[1]
}

resource "aws_vpc_security_group_ingress_rule" "awsgw_workload" {
  count             = local.sw_vpn ? 1 : 0
  security_group_id = aws_security_group.awsgw[0].id
  description       = "Workload traffic to the data centre"
  cidr_ipv4         = var.workload_cidr
  ip_protocol       = "-1"
}

resource "aws_vpc_security_group_egress_rule" "awsgw_all" {
  count             = local.sw_vpn ? 1 : 0
  security_group_id = aws_security_group.awsgw[0].id
  description       = "IPsec, forwarded traffic and package updates"
  cidr_ipv4         = "0.0.0.0/0"
  ip_protocol       = "-1"
}

resource "aws_network_interface" "awsgw" {
  count             = local.sw_vpn ? 1 : 0
  subnet_id         = var.workload_public_subnet_ids[0]
  security_groups   = [aws_security_group.awsgw[0].id]
  source_dest_check = false
  tags              = { Name = "workload-vpn-gateway-eni" }
}

resource "aws_eip" "awsgw" {
  count             = local.sw_vpn ? 1 : 0
  domain            = "vpc"
  network_interface = aws_network_interface.awsgw[0].id
  tags              = { Name = "workload-vpn-gateway" }
}

resource "aws_route" "workload_to_onprem_sw" {
  count                  = local.sw_vpn ? length(var.workload_app_route_table_ids) : 0
  route_table_id         = var.workload_app_route_table_ids[count.index]
  destination_cidr_block = var.onprem_cidr
  network_interface_id   = aws_network_interface.awsgw[0].id
}

# ---------------------------------------------------------------- Router instances (role, profile, Ubuntu + strongSwan)
data "aws_iam_policy_document" "ec2_assume" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["ec2.amazonaws.com"]
    }
  }
}

# Routers can read only the pre-shared keys, plus Session Manager.
resource "aws_iam_role" "cgw" {
  count              = local.cgw ? 1 : 0
  name               = "${var.name_prefix}-vpn-router"
  assume_role_policy = data.aws_iam_policy_document.ec2_assume.json
}

resource "aws_iam_role_policy_attachment" "cgw_ssm" {
  count      = local.cgw ? 1 : 0
  role       = aws_iam_role.cgw[0].name
  policy_arn = "arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore"
}

resource "aws_iam_role_policy" "cgw_psk" {
  count = local.cgw ? 1 : 0
  name  = "read-vpn-psk"
  role  = aws_iam_role.cgw[0].id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["ssm:GetParameter"]
      Resource = aws_ssm_parameter.psk[*].arn
    }]
  })
}

resource "aws_iam_instance_profile" "cgw" {
  count = local.cgw ? 1 : 0
  name  = "${var.name_prefix}-vpn-router"
  role  = aws_iam_role.cgw[0].name
}

resource "aws_instance" "cgw" {
  count                = local.cgw ? 1 : 0
  ami                  = data.aws_ssm_parameter.ubuntu.value
  instance_type        = "t3.micro"
  iam_instance_profile = aws_iam_instance_profile.cgw[0].name

  network_interface {
    network_interface_id = aws_network_interface.cgw[0].id
    device_index         = 0
  }

  user_data = local.enable_vpn ? templatefile("${path.module}/files/strongswan.sh.tftpl", {
    region      = data.aws_region.current.name
    psk1_param  = aws_ssm_parameter.psk[0].name
    psk2_param  = try(aws_ssm_parameter.psk[1].name, "")
    eip         = aws_eip.cgw[0].public_ip
    t1_out      = try(aws_vpn_connection.this[0].tunnel1_address, "")
    t2_out      = try(aws_vpn_connection.this[0].tunnel2_address, "")
    t1_cgw_in   = try(aws_vpn_connection.this[0].tunnel1_cgw_inside_address, "")
    t1_vgw_in   = try(aws_vpn_connection.this[0].tunnel1_vgw_inside_address, "")
    t2_cgw_in   = try(aws_vpn_connection.this[0].tunnel2_cgw_inside_address, "")
    t2_vgw_in   = try(aws_vpn_connection.this[0].tunnel2_vgw_inside_address, "")
    aws_cidrs   = [var.workload_cidr]
    onprem_cidr = var.onprem_cidr
    }) : templatefile("${path.module}/files/strongswan-peer.sh.tftpl", {
    region          = data.aws_region.current.name
    psk_param       = aws_ssm_parameter.psk[0].name
    local_eip       = aws_eip.cgw[0].public_ip
    remote_eip      = try(aws_eip.awsgw[0].public_ip, "")
    local_subnet    = var.onprem_cidr
    remote_subnet   = var.workload_cidr
    auto            = "start"
    masquerade_cidr = var.onprem_cidr
  })
  user_data_replace_on_change = true

  metadata_options {
    http_tokens   = "required"
    http_endpoint = "enabled"
  }

  root_block_device {
    volume_size = 8
    volume_type = "gp3"
    encrypted   = true
  }

  tags       = { Name = "onprem-strongswan-cgw", Role = "vpn-gateway", "IR-Exclude" = "true" }
  depends_on = [aws_route.onprem_internet, aws_iam_role_policy.cgw_psk]
}

resource "aws_instance" "awsgw" {
  count                = local.sw_vpn ? 1 : 0
  ami                  = data.aws_ssm_parameter.ubuntu.value
  instance_type        = "t3.micro"
  iam_instance_profile = aws_iam_instance_profile.cgw[0].name

  network_interface {
    network_interface_id = aws_network_interface.awsgw[0].id
    device_index         = 0
  }

  user_data = templatefile("${path.module}/files/strongswan-peer.sh.tftpl", {
    region          = data.aws_region.current.name
    psk_param       = aws_ssm_parameter.psk[0].name
    local_eip       = aws_eip.awsgw[0].public_ip
    remote_eip      = aws_eip.cgw[0].public_ip
    local_subnet    = var.workload_cidr
    remote_subnet   = var.onprem_cidr
    auto            = "add"
    masquerade_cidr = ""
  })
  user_data_replace_on_change = true

  metadata_options {
    http_tokens   = "required"
    http_endpoint = "enabled"
  }

  root_block_device {
    volume_size = 8
    volume_type = "gp3"
    encrypted   = true
  }

  tags       = { Name = "workload-strongswan-vpn-gateway", Role = "vpn-gateway", "IR-Exclude" = "true" }
  depends_on = [aws_iam_role_policy.cgw_psk]
}

# ======================================================================= Client VPN (FR-12)
resource "tls_private_key" "ca" {
  count     = var.enable_client_vpn ? 1 : 0
  algorithm = "RSA"
  rsa_bits  = 2048
}

resource "tls_self_signed_cert" "ca" {
  count                 = var.enable_client_vpn ? 1 : 0
  private_key_pem       = tls_private_key.ca[0].private_key_pem
  is_ca_certificate     = true
  validity_period_hours = 24 * 365
  allowed_uses          = ["cert_signing", "crl_signing", "digital_signature"]
  subject {
    common_name  = "NileTech Client VPN CA"
    organization = "NileTech (lab)"
  }
}

resource "tls_private_key" "vpn" {
  for_each  = var.enable_client_vpn ? toset(["server", "client"]) : toset([])
  algorithm = "RSA"
  rsa_bits  = 2048
}

resource "tls_cert_request" "vpn" {
  for_each        = var.enable_client_vpn ? toset(["server", "client"]) : toset([])
  private_key_pem = tls_private_key.vpn[each.value].private_key_pem
  dns_names       = ["${each.value}.vpn.niletech.internal"]
  subject {
    common_name  = "${each.value}.vpn.niletech.internal"
    organization = "NileTech (lab)"
  }
}

resource "tls_locally_signed_cert" "vpn" {
  for_each              = var.enable_client_vpn ? toset(["server", "client"]) : toset([])
  cert_request_pem      = tls_cert_request.vpn[each.value].cert_request_pem
  ca_private_key_pem    = tls_private_key.ca[0].private_key_pem
  ca_cert_pem           = tls_self_signed_cert.ca[0].cert_pem
  validity_period_hours = 24 * 365
  allowed_uses          = ["digital_signature", "key_encipherment", each.value == "server" ? "server_auth" : "client_auth"]
}

resource "aws_acm_certificate" "vpn" {
  for_each          = var.enable_client_vpn ? toset(["server", "client"]) : toset([])
  private_key       = tls_private_key.vpn[each.value].private_key_pem
  certificate_body  = tls_locally_signed_cert.vpn[each.value].cert_pem
  certificate_chain = tls_self_signed_cert.ca[0].cert_pem
  tags              = { Name = "client-vpn-${each.value}" }
}

resource "aws_cloudwatch_log_group" "client_vpn" {
  count             = var.enable_client_vpn ? 1 : 0
  name              = "/${var.name_prefix}/client-vpn"
  retention_in_days = 90
  kms_key_id        = var.kms_key_arn
}

resource "aws_cloudwatch_log_stream" "client_vpn" {
  count          = var.enable_client_vpn ? 1 : 0
  name           = "connections"
  log_group_name = aws_cloudwatch_log_group.client_vpn[0].name
}

resource "aws_security_group" "client_vpn" {
  count       = var.enable_client_vpn ? 1 : 0
  name        = "client-vpn-sg"
  description = "Client VPN endpoint: remote employees to the workload VPC"
  vpc_id      = var.workload_vpc_id
  tags        = { Name = "client-vpn-sg" }
}

resource "aws_vpc_security_group_egress_rule" "client_vpn" {
  count             = var.enable_client_vpn ? 1 : 0
  security_group_id = aws_security_group.client_vpn[0].id
  cidr_ipv4         = var.workload_cidr
  ip_protocol       = "-1"
}

resource "aws_ec2_client_vpn_endpoint" "this" {
  count                  = var.enable_client_vpn ? 1 : 0
  description            = "NileTech remote access"
  server_certificate_arn = aws_acm_certificate.vpn["server"].arn
  client_cidr_block      = var.client_vpn_cidr
  split_tunnel           = true
  transport_protocol     = "udp"
  vpc_id                 = var.workload_vpc_id
  security_group_ids     = [aws_security_group.client_vpn[0].id]
  session_timeout_hours  = 8

  authentication_options {
    type                       = "certificate-authentication"
    root_certificate_chain_arn = aws_acm_certificate.vpn["client"].arn
  }

  connection_log_options {
    enabled               = true
    cloudwatch_log_group  = aws_cloudwatch_log_group.client_vpn[0].name
    cloudwatch_log_stream = aws_cloudwatch_log_stream.client_vpn[0].name
  }

  tags = { Name = "${var.name_prefix}-client-vpn" }
}

resource "aws_ec2_client_vpn_network_association" "this" {
  count                  = var.enable_client_vpn ? 1 : 0
  client_vpn_endpoint_id = aws_ec2_client_vpn_endpoint.this[0].id
  subnet_id              = var.workload_app_subnet_ids[0]
}

resource "aws_ec2_client_vpn_authorization_rule" "workload" {
  count                  = var.enable_client_vpn ? 1 : 0
  client_vpn_endpoint_id = aws_ec2_client_vpn_endpoint.this[0].id
  target_network_cidr    = var.workload_cidr
  authorize_all_groups   = true
  description            = "Remote employees reach the workload VPC only"
}
