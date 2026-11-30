output "vpc_ids" {
  value = { shared = aws_vpc.shared.id, partner = aws_vpc.partner.id, onprem = aws_vpc.onprem.id }
}

output "transit_gateway_id" {
  value = var.enable_transit_gateway ? aws_ec2_transit_gateway.this[0].id : ""
}

output "vpn_connection_id" {
  value = local.enable_vpn ? aws_vpn_connection.this[0].id : ""
}

output "vpn_tunnel_addresses" {
  description = "AWS ends of the IPsec tunnels."
  value       = local.cgw_peers
}

output "vpn_mode" {
  value = local.enable_vpn ? "aws" : local.sw_vpn ? "strongswan" : "none"
}

output "aws_vpn_gateway_instance_id" {
  value = local.sw_vpn ? aws_instance.awsgw[0].id : ""
}

output "customer_gateway_ip" {
  value = local.cgw ? aws_eip.cgw[0].public_ip : ""
}

output "strongswan_instance_id" {
  value = local.cgw ? aws_instance.cgw[0].id : ""
}

output "legacy_server_ip" {
  value = try(aws_instance.legacy[0].private_ip, "")
}

output "legacy_server_id" {
  value = try(aws_instance.legacy[0].id, "")
}

output "shared_api_ip" {
  value = try(aws_instance.shared_api[0].private_ip, "")
}

output "partner_client_id" {
  value = try(aws_instance.partner_client[0].id, "")
}

output "privatelink_dns_name" {
  value = var.enable_privatelink ? aws_vpc_endpoint.partner_api[0].dns_entry[0].dns_name : ""
}

output "shared_nlb_arn_suffix" {
  value = var.enable_privatelink ? aws_lb.shared[0].arn_suffix : ""
}

output "client_vpn_endpoint_id" {
  value = var.enable_client_vpn ? aws_ec2_client_vpn_endpoint.this[0].id : ""
}

output "client_vpn_config" {
  description = "OpenVPN profile for a remote employee (contains a private key)."
  sensitive   = true
  value = var.enable_client_vpn ? join("\n", [
    "client",
    "dev tun",
    "proto udp",
    "remote ${trimprefix(aws_ec2_client_vpn_endpoint.this[0].dns_name, "*.")} 443",
    "remote-random-hostname",
    "resolv-retry infinite",
    "nobind",
    "remote-cert-tls server",
    "cipher AES-256-GCM",
    "verb 3",
    "reneg-sec 0",
    "<ca>",
    trimspace(tls_self_signed_cert.ca[0].cert_pem),
    "</ca>",
    "<cert>",
    trimspace(tls_locally_signed_cert.vpn["client"].cert_pem),
    "</cert>",
    "<key>",
    trimspace(tls_private_key.vpn["client"].private_key_pem),
    "</key>",
    "",
  ]) : ""
}
