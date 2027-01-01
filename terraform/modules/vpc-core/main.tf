# Workload VPC (FR-01..FR-06, FR-08, FR-17, FR-26): three tiers in two AZs, NAT for outbound only,
# least-privilege security groups and NACLs, SSM through VPC endpoints, ALB + app tier + RDS.

terraform {
  required_providers {
    aws    = { source = "hashicorp/aws" }
    random = { source = "hashicorp/random" }
  }
}

locals {
  azs         = slice(var.azs, 0, 2)
  az_suffix   = ["a", "b"]
  nat_count   = var.nat_per_az ? 2 : 1
  public_cidr = [cidrsubnet(var.vpc_cidr, 8, 0), cidrsubnet(var.vpc_cidr, 8, 1)]   # 10.10.0.0/24, 10.10.1.0/24
  app_cidr    = [cidrsubnet(var.vpc_cidr, 8, 10), cidrsubnet(var.vpc_cidr, 8, 11)] # 10.10.10.0/24, 10.10.11.0/24
  data_cidr   = [cidrsubnet(var.vpc_cidr, 8, 20), cidrsubnet(var.vpc_cidr, 8, 21)] # 10.10.20.0/24, 10.10.21.0/24
  use_https   = var.enable_alb && var.domain_name != "" && var.hosted_zone_id != ""
  alb_port    = local.use_https ? 443 : 80

  # NileTech Store on the app tier (apps/store in the repository)
  store            = var.enable_store && var.enable_rds
  store_dir        = "${path.module}/../../../apps/store"
  store_db_name    = "niletech_store"
  store_db_user    = "store_app"
  store_secret_key = "/niletech/store/session-key"
  # One simple pattern per call: on Windows a {a,b/c} brace pattern fails ("syntax error in pattern").
  store_files = local.store ? setunion(
    fileset(local.store_dir, "app.py"),
    fileset(local.store_dir, "requirements.txt"),
    fileset(local.store_dir, "templates/*.html"),
    fileset(local.store_dir, "static/*.css"),
  ) : toset([])
  app_user_data = templatefile("${path.module}/files/app-user-data.sh.tftpl", {
    store            = local.store
    files            = local.store ? { for f in local.store_files : f => file("${local.store_dir}/${f}") } : {}
    db_host          = var.enable_rds ? aws_db_instance.this[0].address : ""
    db_port          = 3306
    db_name          = local.store_db_name
    db_user          = local.store_db_user
    secret_parameter = local.store_secret_key
    region           = data.aws_region.current.name
  })
}

data "aws_caller_identity" "current" {}

data "aws_region" "current" {}

# ---------------------------------------------------------------- VPC and subnets
resource "aws_vpc" "this" {
  cidr_block           = var.vpc_cidr
  enable_dns_support   = true
  enable_dns_hostnames = true
  tags                 = { Name = "workload-vpc" }
}

resource "aws_default_security_group" "this" {
  vpc_id = aws_vpc.this.id
  tags   = { Name = "default (locked by Terraform)" }
}

resource "aws_internet_gateway" "this" {
  vpc_id = aws_vpc.this.id
  tags   = { Name = "workload-igw" }
}

resource "aws_subnet" "public" {
  count             = 2
  vpc_id            = aws_vpc.this.id
  cidr_block        = local.public_cidr[count.index]
  availability_zone = local.azs[count.index]
  tags              = { Name = "public-${local.az_suffix[count.index]}", Tier = "public" }
}

resource "aws_subnet" "app" {
  count             = 2
  vpc_id            = aws_vpc.this.id
  cidr_block        = local.app_cidr[count.index]
  availability_zone = local.azs[count.index]
  tags              = { Name = "app-${local.az_suffix[count.index]}", Tier = "app" }
}

resource "aws_subnet" "data" {
  count             = 2
  vpc_id            = aws_vpc.this.id
  cidr_block        = local.data_cidr[count.index]
  availability_zone = local.azs[count.index]
  tags              = { Name = "data-${local.az_suffix[count.index]}", Tier = "data" }
}

# ---------------------------------------------------------------- Routing (FR-02)
resource "aws_eip" "nat" {
  count  = local.nat_count
  domain = "vpc"
  tags   = { Name = "workload-nat-${local.az_suffix[count.index]}" }
}

resource "aws_nat_gateway" "this" {
  count         = local.nat_count
  allocation_id = aws_eip.nat[count.index].id
  subnet_id     = aws_subnet.public[count.index].id
  tags          = { Name = "workload-nat-${local.az_suffix[count.index]}" }
  depends_on    = [aws_internet_gateway.this]
}

resource "aws_route_table" "public" {
  vpc_id = aws_vpc.this.id
  tags   = { Name = "workload-public-rt" }
}

resource "aws_route" "public_internet" {
  route_table_id         = aws_route_table.public.id
  destination_cidr_block = "0.0.0.0/0"
  gateway_id             = aws_internet_gateway.this.id
}

resource "aws_route_table_association" "public" {
  count          = 2
  subnet_id      = aws_subnet.public[count.index].id
  route_table_id = aws_route_table.public.id
}

resource "aws_route_table" "app" {
  count  = 2
  vpc_id = aws_vpc.this.id
  tags   = { Name = "workload-app-rt-${local.az_suffix[count.index]}" }
}

resource "aws_route" "app_nat" {
  count                  = 2
  route_table_id         = aws_route_table.app[count.index].id
  destination_cidr_block = "0.0.0.0/0"
  nat_gateway_id         = aws_nat_gateway.this[var.nat_per_az ? count.index : 0].id
}

resource "aws_route_table_association" "app" {
  count          = 2
  subnet_id      = aws_subnet.app[count.index].id
  route_table_id = aws_route_table.app[count.index].id
}

# The data tier has no route to the internet at all.
resource "aws_route_table" "data" {
  vpc_id = aws_vpc.this.id
  tags   = { Name = "workload-data-rt" }
}

resource "aws_route_table_association" "data" {
  count          = 2
  subnet_id      = aws_subnet.data[count.index].id
  route_table_id = aws_route_table.data.id
}

# ---------------------------------------------------------------- NACLs per tier (FR-06)
resource "aws_network_acl" "public" {
  vpc_id     = aws_vpc.this.id
  subnet_ids = aws_subnet.public[*].id
  tags       = { Name = "workload-public-nacl" }

  ingress {
    rule_no    = 100
    action     = "allow"
    protocol   = "tcp"
    cidr_block = "0.0.0.0/0"
    from_port  = 80
    to_port    = 80
  }
  ingress {
    rule_no    = 110
    action     = "allow"
    protocol   = "tcp"
    cidr_block = "0.0.0.0/0"
    from_port  = 443
    to_port    = 443
  }
  ingress {
    rule_no    = 120
    action     = "allow"
    protocol   = "tcp"
    cidr_block = "0.0.0.0/0"
    from_port  = 1024
    to_port    = 65535
  }
  ingress {
    rule_no    = 130
    action     = "allow"
    protocol   = "udp"
    cidr_block = "0.0.0.0/0"
    from_port  = 1024
    to_port    = 65535
  }
  ingress {
    rule_no    = 140
    action     = "allow"
    protocol   = "-1"
    cidr_block = var.vpc_cidr
    from_port  = 0
    to_port    = 0
  }
  ingress {
    # IKE for the self-managed IPsec gateway (vpn_mode = "strongswan"); its security group allows only the peer.
    rule_no    = 150
    action     = "allow"
    protocol   = "udp"
    cidr_block = "0.0.0.0/0"
    from_port  = 500
    to_port    = 500
  }
  egress {
    rule_no    = 100
    action     = "allow"
    protocol   = "-1"
    cidr_block = "0.0.0.0/0"
    from_port  = 0
    to_port    = 0
  }
}

resource "aws_network_acl" "app" {
  vpc_id     = aws_vpc.this.id
  subnet_ids = aws_subnet.app[*].id
  tags       = { Name = "workload-app-nacl" }

  dynamic "ingress" {
    for_each = { for i, cidr in distinct([var.vpc_cidr, var.shared_cidr, var.onprem_cidr, var.client_vpn_cidr]) : i => cidr }
    content {
      rule_no    = 100 + ingress.key * 10
      action     = "allow"
      protocol   = "-1"
      cidr_block = ingress.value
      from_port  = 0
      to_port    = 0
    }
  }
  ingress {
    rule_no    = 200
    action     = "allow"
    protocol   = "tcp"
    cidr_block = "0.0.0.0/0"
    from_port  = 1024
    to_port    = 65535
  }
  ingress {
    rule_no    = 210
    action     = "allow"
    protocol   = "udp"
    cidr_block = "0.0.0.0/0"
    from_port  = 1024
    to_port    = 65535
  }
  egress {
    rule_no    = 100
    action     = "allow"
    protocol   = "-1"
    cidr_block = "0.0.0.0/0"
    from_port  = 0
    to_port    = 0
  }
}

resource "aws_network_acl" "data" {
  vpc_id     = aws_vpc.this.id
  subnet_ids = aws_subnet.data[*].id
  tags       = { Name = "workload-data-nacl" }

  dynamic "ingress" {
    for_each = { for i, cidr in local.app_cidr : i => cidr }
    content {
      rule_no    = 100 + ingress.key * 10
      action     = "allow"
      protocol   = "tcp"
      cidr_block = ingress.value
      from_port  = 3306
      to_port    = 3306
    }
  }
  ingress {
    rule_no    = 200
    action     = "allow"
    protocol   = "tcp"
    cidr_block = var.vpc_cidr
    from_port  = 1024
    to_port    = 65535
  }
  egress {
    rule_no    = 100
    action     = "allow"
    protocol   = "tcp"
    cidr_block = var.vpc_cidr
    from_port  = 1024
    to_port    = 65535
  }
}

# ---------------------------------------------------------------- Security groups (FR-06)
data "aws_ec2_managed_prefix_list" "cloudfront" {
  name = "com.amazonaws.global.cloudfront.origin-facing"
}

resource "aws_security_group" "alb" {
  name        = "alb-sg"
  description = "Internet-facing ALB: only CloudFront origin-facing addresses"
  vpc_id      = aws_vpc.this.id
  tags        = { Name = "alb-sg" }
}

resource "aws_security_group" "app" {
  name        = "app-sg"
  description = "Application tier"
  vpc_id      = aws_vpc.this.id
  tags        = { Name = "app-sg" }
}

resource "aws_security_group" "db" {
  name        = "db-sg"
  description = "RDS MySQL: only the application tier and the security platform"
  vpc_id      = aws_vpc.this.id
  tags        = { Name = "db-sg" }
}

resource "aws_security_group" "endpoints" {
  name        = "endpoints-sg"
  description = "Interface VPC endpoints (HTTPS from inside the VPC)"
  vpc_id      = aws_vpc.this.id
  tags        = { Name = "endpoints-sg" }
}

resource "aws_security_group" "platform" {
  name        = "platform-sg"
  description = "NileTech security platform instance: no inbound, reached through Session Manager"
  vpc_id      = aws_vpc.this.id
  tags        = { Name = "platform-sg" }
}

resource "aws_security_group" "drill" {
  name        = "drill-sg"
  description = "Throw-away instance for response drills"
  vpc_id      = aws_vpc.this.id
  tags        = { Name = "drill-sg" }
}

# ALB
resource "aws_vpc_security_group_ingress_rule" "alb_from_cloudfront" {
  security_group_id = aws_security_group.alb.id
  description       = "CloudFront origin-facing servers"
  prefix_list_id    = data.aws_ec2_managed_prefix_list.cloudfront.id
  ip_protocol       = "tcp"
  from_port         = local.alb_port
  to_port           = local.alb_port
}

resource "aws_vpc_security_group_egress_rule" "alb_to_app" {
  security_group_id            = aws_security_group.alb.id
  referenced_security_group_id = aws_security_group.app.id
  ip_protocol                  = "tcp"
  from_port                    = 80
  to_port                      = 80
}

# App
resource "aws_vpc_security_group_ingress_rule" "app_from_alb" {
  security_group_id            = aws_security_group.app.id
  referenced_security_group_id = aws_security_group.alb.id
  ip_protocol                  = "tcp"
  from_port                    = 80
  to_port                      = 80
}

resource "aws_vpc_security_group_ingress_rule" "app_from_hybrid_http" {
  for_each          = toset([var.onprem_cidr, var.client_vpn_cidr, var.vpc_cidr])
  security_group_id = aws_security_group.app.id
  description       = "HTTP from on-prem, Client VPN and inside the VPC"
  cidr_ipv4         = each.value
  ip_protocol       = "tcp"
  from_port         = 80
  to_port           = 80
}

resource "aws_vpc_security_group_ingress_rule" "app_from_hybrid_icmp" {
  for_each          = toset([var.onprem_cidr, var.client_vpn_cidr, var.vpc_cidr])
  security_group_id = aws_security_group.app.id
  description       = "Ping for connectivity tests"
  cidr_ipv4         = each.value
  ip_protocol       = "icmp"
  from_port         = -1
  to_port           = -1
}

resource "aws_vpc_security_group_egress_rule" "app_https" {
  security_group_id = aws_security_group.app.id
  description       = "Packages and AWS APIs through the NAT gateway"
  cidr_ipv4         = "0.0.0.0/0"
  ip_protocol       = "tcp"
  from_port         = 443
  to_port           = 443
}

resource "aws_vpc_security_group_egress_rule" "app_shared_api" {
  security_group_id = aws_security_group.app.id
  description       = "Internal API in the shared-services VPC over the Transit Gateway"
  cidr_ipv4         = var.shared_cidr
  ip_protocol       = "tcp"
  from_port         = 8080
  to_port           = 8080
}

resource "aws_vpc_security_group_egress_rule" "app_onprem_http" {
  security_group_id = aws_security_group.app.id
  description       = "Legacy on-prem system over the Site-to-Site VPN"
  cidr_ipv4         = var.onprem_cidr
  ip_protocol       = "tcp"
  from_port         = 80
  to_port           = 80
}

resource "aws_vpc_security_group_egress_rule" "app_icmp" {
  for_each          = toset([var.onprem_cidr, var.shared_cidr])
  security_group_id = aws_security_group.app.id
  description       = "Ping for connectivity tests"
  cidr_ipv4         = each.value
  ip_protocol       = "icmp"
  from_port         = -1
  to_port           = -1
}

resource "aws_vpc_security_group_egress_rule" "app_to_db" {
  security_group_id            = aws_security_group.app.id
  referenced_security_group_id = aws_security_group.db.id
  ip_protocol                  = "tcp"
  from_port                    = 3306
  to_port                      = 3306
}

# DB
resource "aws_vpc_security_group_ingress_rule" "db_from" {
  for_each                     = { app = aws_security_group.app.id, platform = aws_security_group.platform.id }
  security_group_id            = aws_security_group.db.id
  referenced_security_group_id = each.value
  ip_protocol                  = "tcp"
  from_port                    = 3306
  to_port                      = 3306
}

# Endpoints
resource "aws_vpc_security_group_ingress_rule" "endpoints_https" {
  security_group_id = aws_security_group.endpoints.id
  cidr_ipv4         = var.vpc_cidr
  ip_protocol       = "tcp"
  from_port         = 443
  to_port           = 443
}

# Platform
resource "aws_vpc_security_group_egress_rule" "platform_https" {
  security_group_id = aws_security_group.platform.id
  description       = "AWS APIs through the NAT gateway"
  cidr_ipv4         = "0.0.0.0/0"
  ip_protocol       = "tcp"
  from_port         = 443
  to_port           = 443
}

resource "aws_vpc_security_group_egress_rule" "platform_db" {
  security_group_id            = aws_security_group.platform.id
  referenced_security_group_id = aws_security_group.db.id
  ip_protocol                  = "tcp"
  from_port                    = 3306
  to_port                      = 3306
}

# Drill
resource "aws_vpc_security_group_egress_rule" "drill_https" {
  security_group_id = aws_security_group.drill.id
  cidr_ipv4         = "0.0.0.0/0"
  ip_protocol       = "tcp"
  from_port         = 443
  to_port           = 443
}

# ---------------------------------------------------------------- VPC endpoints (FR-05, FR-08)
resource "aws_vpc_endpoint" "s3" {
  vpc_id            = aws_vpc.this.id
  service_name      = "com.amazonaws.${data.aws_region.current.name}.s3"
  vpc_endpoint_type = "Gateway"
  route_table_ids   = concat(aws_route_table.app[*].id, [aws_route_table.data.id])
  tags              = { Name = "s3-gateway-endpoint" }
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "OwnAccountBuckets"
        Effect    = "Allow"
        Principal = "*"
        Action    = "s3:*"
        Resource  = "*"
        Condition = { StringEquals = { "aws:ResourceAccount" = var.account_id } }
      },
      {
        Sid       = "OsPackagesAndAgents"
        Effect    = "Allow"
        Principal = "*"
        Action    = ["s3:GetObject"]
        Resource = [
          "arn:aws:s3:::al2023-repos-*/*",
          "arn:aws:s3:::amazonlinux-2-repos-*/*",
          "arn:aws:s3:::amazon-ssm-*/*",
          "arn:aws:s3:::aws-ssm-*/*",
          "arn:aws:s3:::aws-ssm-document-attachments-*/*",
          "arn:aws:s3:::patch-baseline-snapshot-*/*",
        ]
      },
    ]
  })
}

resource "aws_vpc_endpoint" "interface" {
  for_each            = var.enable_interface_endpoints ? toset(["ssm", "ssmmessages", "ec2messages"]) : toset([])
  vpc_id              = aws_vpc.this.id
  service_name        = "com.amazonaws.${data.aws_region.current.name}.${each.value}"
  vpc_endpoint_type   = "Interface"
  private_dns_enabled = true
  subnet_ids          = slice(aws_subnet.app[*].id, 0, var.endpoint_az_count)
  security_group_ids  = [aws_security_group.endpoints.id]
  tags                = { Name = "${each.value}-endpoint" }
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = "*"
      Action    = "*"
      Resource  = "*"
      Condition = { StringEquals = { "aws:PrincipalAccount" = var.account_id } }
    }]
  })
}

# ---------------------------------------------------------------- Flow logs (FR-17): S3 for Athena + CloudWatch Logs
resource "aws_flow_log" "s3" {
  vpc_id                   = aws_vpc.this.id
  traffic_type             = "ALL"
  log_destination_type     = "s3"
  log_destination          = var.flow_logs_bucket_arn
  max_aggregation_interval = 60
  tags                     = { Name = "workload-vpc-flow-logs-s3" }
}

resource "aws_flow_log" "cloudwatch" {
  vpc_id                   = aws_vpc.this.id
  traffic_type             = "ALL"
  log_destination_type     = "cloud-watch-logs"
  log_destination          = var.flow_logs_log_group_arn
  iam_role_arn             = var.flow_logs_role_arn
  max_aggregation_interval = 60
  tags                     = { Name = "workload-vpc-flow-logs-cw" }
}

# ---------------------------------------------------------------- Instance role for managed instances (SSM, no SSH)
data "aws_iam_policy_document" "ec2_assume" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["ec2.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "instance" {
  name               = "${var.name_prefix}-ssm-instance-role"
  assume_role_policy = data.aws_iam_policy_document.ec2_assume.json
}

resource "aws_iam_role_policy_attachment" "instance_ssm" {
  role       = aws_iam_role.instance.name
  policy_arn = "arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore"
}

resource "aws_iam_instance_profile" "instance" {
  name = "${var.name_prefix}-ssm-instance-profile"
  role = aws_iam_role.instance.name
}

# ---------------------------------------------------------------- App tier identity (least privilege)
# The app servers get their own role: SSM for management, rds-db:connect as the store user only,
# and the store's session key. Nothing else (the drill and test instances keep the plain SSM role).
resource "aws_iam_role" "app" {
  name               = "${var.name_prefix}-app-role"
  assume_role_policy = data.aws_iam_policy_document.ec2_assume.json
}

resource "aws_iam_role_policy_attachment" "app_ssm" {
  role       = aws_iam_role.app.name
  policy_arn = "arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore"
}

resource "aws_iam_role_policy" "app_store" {
  count = local.store ? 1 : 0
  name  = "store-database-and-session-key"
  role  = aws_iam_role.app.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid      = "ConnectAsStoreUserOnly"
        Effect   = "Allow"
        Action   = "rds-db:connect"
        Resource = "arn:aws:rds-db:${data.aws_region.current.name}:${data.aws_caller_identity.current.account_id}:dbuser:${aws_db_instance.this[0].resource_id}/${local.store_db_user}"
      },
      {
        Sid      = "ReadSessionKey"
        Effect   = "Allow"
        Action   = "ssm:GetParameter"
        Resource = aws_ssm_parameter.store_session_key[0].arn
      },
    ]
  })
}

resource "aws_iam_instance_profile" "app" {
  name = "${var.name_prefix}-app-profile"
  role = aws_iam_role.app.name
}

# Signs the store's session cookies; shared by every app server so a customer stays signed in across them.
resource "random_password" "store_session_key" {
  count   = local.store ? 1 : 0
  length  = 64
  special = false
}

resource "aws_ssm_parameter" "store_session_key" {
  count       = local.store ? 1 : 0
  name        = local.store_secret_key
  description = "NileTech Store session signing key"
  type        = "SecureString"
  value       = random_password.store_session_key[0].result
}

data "aws_ssm_parameter" "al2023" {
  name = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
}

# ---------------------------------------------------------------- Application tier (FR-03)
resource "aws_lb" "app" {
  count                      = var.enable_alb ? 1 : 0
  name                       = "${var.name_prefix}-alb"
  load_balancer_type         = "application"
  internal                   = false
  subnets                    = aws_subnet.public[*].id
  security_groups            = [aws_security_group.alb.id]
  drop_invalid_header_fields = true
  enable_deletion_protection = false

  access_logs {
    bucket  = var.alb_logs_bucket
    enabled = true
  }
}

resource "aws_lb_target_group" "app" {
  count                = var.enable_alb ? 1 : 0
  name                 = "${var.name_prefix}-app-tg"
  port                 = 80
  protocol             = "HTTP"
  vpc_id               = aws_vpc.this.id
  target_type          = "instance"
  deregistration_delay = 30

  health_check {
    path                = "/health"
    matcher             = "200"
    interval            = 15
    healthy_threshold   = 2
    unhealthy_threshold = 3
  }
}

# Application servers (fixed instances: Auto Scaling needs its service-linked role, which AWS free-plan
# projects do not let it assume). Spread over both AZs; the ALB checks their health.
resource "aws_instance" "app" {
  count                  = var.app_instance_count
  ami                    = data.aws_ssm_parameter.al2023.value
  instance_type          = var.app_instance_type
  subnet_id              = aws_subnet.app[count.index % 2].id
  vpc_security_group_ids = [aws_security_group.app.id]
  iam_instance_profile   = aws_iam_instance_profile.app.name
  # gzip: the store's source is in the user data, and the limit is 16 KB. A change builds new app servers
  # (immutable app tier; the data is in RDS).
  user_data_base64            = base64gzip(local.app_user_data)
  user_data_replace_on_change = true

  metadata_options {
    http_tokens                 = "required"
    http_endpoint               = "enabled"
    http_put_response_hop_limit = 1
  }

  root_block_device {
    volume_size = 8
    volume_type = "gp3"
    encrypted   = true
  }

  tags        = { Name = "${var.name_prefix}-app-${count.index + 1}", Tier = "app" }
  volume_tags = { Name = "${var.name_prefix}-app-${count.index + 1}", Tier = "app" }

  lifecycle {
    # The playbook swaps the security groups and adds tags when it isolates an instance; don't undo it.
    ignore_changes = [ami, vpc_security_group_ids, tags["Compromised"], tags["IR-Finding"], tags["IR-IsolatedAt"], tags["IR-OriginalSGs"]]
  }

  depends_on = [aws_route.app_nat, aws_iam_role_policy.app_store]
}

resource "aws_lb_target_group_attachment" "app" {
  count            = var.enable_alb ? var.app_instance_count : 0
  target_group_arn = aws_lb_target_group.app[0].arn
  target_id        = aws_instance.app[count.index].id
  port             = 80
}

# Only requests that carry CloudFront's secret header reach the app (origin cloaking).
resource "aws_lb_listener" "http" {
  count             = var.enable_alb && !local.use_https ? 1 : 0
  load_balancer_arn = aws_lb.app[0].arn
  port              = 80
  protocol          = "HTTP"

  default_action {
    type = "fixed-response"
    fixed_response {
      content_type = "text/plain"
      message_body = "Forbidden"
      status_code  = "403"
    }
  }
}

resource "aws_lb_listener" "https" {
  count             = local.use_https ? 1 : 0
  load_balancer_arn = aws_lb.app[0].arn
  port              = 443
  protocol          = "HTTPS"
  ssl_policy        = "ELBSecurityPolicy-TLS13-1-2-2021-06"
  certificate_arn   = aws_acm_certificate_validation.alb[0].certificate_arn

  default_action {
    type = "fixed-response"
    fixed_response {
      content_type = "text/plain"
      message_body = "Forbidden"
      status_code  = "403"
    }
  }
}

resource "aws_lb_listener_rule" "from_cloudfront" {
  count        = var.enable_alb ? 1 : 0
  listener_arn = local.use_https ? aws_lb_listener.https[0].arn : aws_lb_listener.http[0].arn
  priority     = 10

  condition {
    http_header {
      http_header_name = "X-Origin-Verify"
      values           = [var.origin_verify_secret]
    }
  }

  action {
    type             = "forward"
    target_group_arn = aws_lb_target_group.app[0].arn
  }
}

# Optional custom domain for the ALB origin (HTTPS between CloudFront and the ALB)
resource "aws_acm_certificate" "alb" {
  count             = local.use_https ? 1 : 0
  domain_name       = "origin.${var.domain_name}"
  validation_method = "DNS"
  lifecycle {
    create_before_destroy = true
  }
}

resource "aws_route53_record" "alb_validation" {
  for_each = local.use_https ? {
    for o in aws_acm_certificate.alb[0].domain_validation_options : o.domain_name => o
  } : {}
  zone_id         = var.hosted_zone_id
  name            = each.value.resource_record_name
  type            = each.value.resource_record_type
  records         = [each.value.resource_record_value]
  ttl             = 300
  allow_overwrite = true
}

resource "aws_acm_certificate_validation" "alb" {
  count                   = local.use_https ? 1 : 0
  certificate_arn         = aws_acm_certificate.alb[0].arn
  validation_record_fqdns = [for r in aws_route53_record.alb_validation : r.fqdn]
}

resource "aws_route53_record" "alb" {
  count   = local.use_https ? 1 : 0
  zone_id = var.hosted_zone_id
  name    = "origin.${var.domain_name}"
  type    = "A"
  alias {
    name                   = aws_lb.app[0].dns_name
    zone_id                = aws_lb.app[0].zone_id
    evaluate_target_health = true
  }
}

# ---------------------------------------------------------------- Database tier (FR-04)
resource "aws_db_subnet_group" "this" {
  count      = var.enable_rds ? 1 : 0
  name       = "${var.name_prefix}-data"
  subnet_ids = aws_subnet.data[*].id
}

resource "aws_db_parameter_group" "this" {
  count  = var.enable_rds ? 1 : 0
  name   = "${var.name_prefix}-mysql80-tls"
  family = "mysql8.0"

  parameter {
    name  = "require_secure_transport"
    value = "1"
  }
}

resource "aws_db_instance" "this" {
  count                               = var.enable_rds ? 1 : 0
  identifier                          = "${var.name_prefix}-db"
  engine                              = "mysql"
  engine_version                      = "8.0"
  instance_class                      = var.rds_instance_class
  allocated_storage                   = 20
  max_allocated_storage               = var.rds_max_allocated_storage > 0 ? var.rds_max_allocated_storage : null
  storage_type                        = "gp3"
  storage_encrypted                   = true
  db_name                             = "cloud_security_monitoring"
  username                            = "niletech_admin"
  manage_master_user_password         = true
  db_subnet_group_name                = aws_db_subnet_group.this[0].name
  parameter_group_name                = aws_db_parameter_group.this[0].name
  vpc_security_group_ids              = [aws_security_group.db.id]
  publicly_accessible                 = false
  multi_az                            = var.rds_multi_az
  backup_retention_period             = var.rds_backup_retention_days
  copy_tags_to_snapshot               = true
  auto_minor_version_upgrade          = true
  iam_database_authentication_enabled = true
  deletion_protection                 = false
  skip_final_snapshot                 = var.rds_skip_final_snapshot
  final_snapshot_identifier           = var.rds_skip_final_snapshot ? null : "${var.name_prefix}-db-final"
  enabled_cloudwatch_logs_exports     = ["error", "slowquery"]
  apply_immediately                   = true
}

# ---------------------------------------------------------------- Drill instance (FR-21)
# The platform's "C2 DNS lookup" drill runs on instances tagged IR-Drill=true. GuardDuty flags it and
# the playbook isolates it: that is the point. Re-create it with: terraform apply -replace=module.vpc_core.aws_instance.drill[0]
resource "aws_instance" "drill" {
  count                  = var.enable_drill_instance ? 1 : 0
  ami                    = data.aws_ssm_parameter.al2023.value
  instance_type          = "t3.micro"
  subnet_id              = aws_subnet.app[1].id
  vpc_security_group_ids = [aws_security_group.drill.id]
  iam_instance_profile   = aws_iam_instance_profile.instance.name

  metadata_options {
    http_tokens   = "required"
    http_endpoint = "enabled"
  }

  root_block_device {
    volume_size = 8
    volume_type = "gp3"
    encrypted   = true
  }

  tags = { Name = "${var.name_prefix}-drill-target", "IR-Drill" = "true" }

  lifecycle {
    # The playbook changes its security groups and tags; don't fight it.
    ignore_changes = [vpc_security_group_ids, tags["Compromised"], tags["IR-Finding"], tags["IR-IsolatedAt"], tags["IR-OriginalSGs"]]
  }

  depends_on = [aws_route.app_nat]
}
