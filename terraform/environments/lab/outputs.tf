output "account_id" {
  value = local.account_id
}

output "website_url" {
  description = "Public website: CloudFront + WAF; /app/ goes to the ALB and the private app tier."
  value       = try(module.edge[0].website_url, "")
}

output "cloudfront_distribution_id" {
  value = try(module.edge[0].cloudfront_distribution_id, "")
}

output "alb_dns_name" {
  description = "Direct requests to the ALB are refused (403): only CloudFront carries the secret header."
  value       = module.vpc_core.alb_dns_name
}

output "platform_instance_id" {
  value = module.platform.instance_id
}

output "platform_open_command" {
  description = "Run on your laptop (AWS CLI + Session Manager plugin), keep it open, then browse to http://localhost:8080"
  value       = "aws ssm start-session --region ${var.region} --target ${module.platform.instance_id} --document-name AWS-StartPortForwardingSession --parameters portNumber=80,localPortNumber=8080"
}

output "platform_setup_token_command" {
  description = "First visit only: read the one-time setup token on the instance."
  value       = "aws ssm start-session --region ${var.region} --target ${module.platform.instance_id}   # then: sudo cat /var/lib/niletech/setup-token"
}

output "sns_topic_arn" {
  value = module.detection.sns_topic_arn
}

output "guardduty_detector_id" {
  value = module.detection.guardduty_detector_id
}

output "dashboard_url" {
  value = "https://${var.region}.console.aws.amazon.com/cloudwatch/home?region=${var.region}#dashboards/dashboard/${module.dashboard.dashboard_name}"
}

output "central_log_bucket" {
  value = module.logging.central_bucket_name
}

output "transit_gateway_id" {
  value = module.hybrid.transit_gateway_id
}

output "vpn_connection_id" {
  value = module.hybrid.vpn_connection_id
}

output "vpn_mode" {
  value = module.hybrid.vpn_mode
}

output "vpn_tunnel_addresses" {
  value = module.hybrid.vpn_tunnel_addresses
}

output "findings_source" {
  value = var.findings_source
}

output "test_targets" {
  description = "Addresses used by the connectivity tests (docs/testing.md)."
  value = {
    legacy_onprem_server   = module.hybrid.legacy_server_ip
    legacy_server_instance = module.hybrid.legacy_server_id
    shared_internal_api    = "http://${module.hybrid.shared_api_ip}:8080/"
    partner_client         = module.hybrid.partner_client_id
    privatelink_endpoint   = module.hybrid.privatelink_dns_name
    strongswan_router      = module.hybrid.strongswan_instance_id
    aws_vpn_gateway        = module.hybrid.aws_vpn_gateway_instance_id
    drill_instance         = module.vpc_core.drill_instance_id
  }
}

output "rds_endpoint" {
  value = module.vpc_core.rds_address
}

output "client_vpn_endpoint_id" {
  value = module.hybrid.client_vpn_endpoint_id
}

output "client_vpn_config" {
  description = "terraform output -raw client_vpn_config > niletech.ovpn  (contains a private key: keep it safe)"
  value       = module.hybrid.client_vpn_config
  sensitive   = true
}

output "platform_users_command" {
  description = "Temporary passwords of accounts from users.auto.tfvars that haven't signed in yet: open a session, then run this."
  value       = "aws ssm start-session --region ${var.region} --target ${module.platform.instance_id}   # then: sudo niletech sync-users"
}

output "platform_users_count" {
  value = module.platform.users_count
}

output "store_url" {
  description = "NileTech Store (register, sign in, shop) behind CloudFront + WAF."
  value       = var.enable_alb && var.enable_edge && var.enable_store ? "${try(module.edge[0].website_url, "")}app/" : ""
}
