output "vpc_id" {
  value = aws_vpc.this.id
}

output "vpc_cidr" {
  value = aws_vpc.this.cidr_block
}

output "public_subnet_ids" {
  value = aws_subnet.public[*].id
}

output "app_subnet_ids" {
  value = aws_subnet.app[*].id
}

output "data_subnet_ids" {
  value = aws_subnet.data[*].id
}

output "app_route_table_ids" {
  value = aws_route_table.app[*].id
}

output "data_route_table_id" {
  value = aws_route_table.data.id
}

output "app_security_group_id" {
  value = aws_security_group.app.id
}

output "platform_security_group_id" {
  value = aws_security_group.platform.id
}

output "instance_profile_name" {
  value = aws_iam_instance_profile.instance.name
}

output "nat_gateway_ids" {
  value = aws_nat_gateway.this[*].id
}

output "alb_arn_suffix" {
  value = var.enable_alb ? aws_lb.app[0].arn_suffix : ""
}

output "alb_dns_name" {
  value = var.enable_alb ? aws_lb.app[0].dns_name : ""
}

output "target_group_arn_suffix" {
  value = var.enable_alb ? aws_lb_target_group.app[0].arn_suffix : ""
}

output "app_instance_ids" {
  value = aws_instance.app[*].id
}

output "origin_domain" {
  description = "What CloudFront connects to for /app/*."
  value       = local.use_https ? "origin.${var.domain_name}" : var.enable_alb ? aws_lb.app[0].dns_name : ""
}

output "origin_https" {
  value = local.use_https
}

output "rds_identifier" {
  value = var.enable_rds ? aws_db_instance.this[0].identifier : ""
}

output "rds_address" {
  value = var.enable_rds ? aws_db_instance.this[0].address : ""
}

output "rds_secret_arn" {
  value = var.enable_rds ? aws_db_instance.this[0].master_user_secret[0].secret_arn : ""
}

output "drill_instance_id" {
  value = var.enable_drill_instance ? aws_instance.drill[0].id : ""
}

output "store_db" {
  description = "Database and IAM-authenticated user of the NileTech Store (empty when the store is off)."
  value       = local.store ? { database = local.store_db_name, user = local.store_db_user } : null
}
