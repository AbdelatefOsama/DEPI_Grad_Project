# NileTech lab environment: wires the modules together (System Design Part 1, section 4).

data "aws_caller_identity" "current" {}

data "aws_availability_zones" "available" {
  state = "available"
  filter {
    name   = "opt-in-status"
    values = ["opt-in-not-required"]
  }
}

locals {
  name_prefix = "niletech"
  account_id  = data.aws_caller_identity.current.account_id
  azs         = slice(data.aws_availability_zones.available.names, 0, 2)
  repo_root   = "${path.root}/../../.."

  cidr = {
    workload   = "10.10.0.0/16"
    shared     = "10.20.0.0/16"
    partner    = "10.30.0.0/16"
    onprem     = "172.16.0.0/16"
    client_vpn = "10.100.0.0/22"
  }

  vpn_enabled = var.enable_transit_gateway && var.vpn_mode == "aws"
}

# Stop at plan time, before anything is created, if the credentials point at the wrong account.
resource "terraform_data" "account_guard" {
  input = local.account_id
  lifecycle {
    precondition {
      condition     = var.vpn_mode != "aws" || var.enable_transit_gateway
      error_message = "vpn_mode = \"aws\" needs enable_transit_gateway = true. Use vpn_mode = \"strongswan\" without a Transit Gateway."
    }
    precondition {
      condition     = local.account_id == var.expected_account_id
      error_message = "These AWS credentials belong to account ${local.account_id}, not ${var.expected_account_id}. Fix your AWS profile, or change expected_account_id on purpose."
    }
    precondition {
      condition     = fileexists("${path.root}/${var.platform_release_zip}")
      error_message = "Platform release not found at ${var.platform_release_zip}. Put niletech-security-platform-${var.platform_release_version}.zip in the release/ folder of the repository."
    }
  }
}

resource "random_password" "origin_verify" {
  length  = 40
  special = false
}

# ---------------------------------------------------------------- Logging first: everything else writes to it
module "logging" {
  source                  = "../../modules/centralized-logging"
  name_prefix             = local.name_prefix
  account_id              = local.account_id
  region                  = var.region
  caller_arn              = data.aws_caller_identity.current.arn
  log_admin_arns          = var.log_admin_arns
  log_retention_days      = var.log_retention_days
  queries_dir             = "${local.repo_root}/athena-queries"
  cloudtrail_multi_region = var.cloudtrail_multi_region
}

# ---------------------------------------------------------------- Network
module "vpc_core" {
  source                     = "../../modules/vpc-core"
  name_prefix                = local.name_prefix
  account_id                 = local.account_id
  azs                        = local.azs
  vpc_cidr                   = local.cidr.workload
  shared_cidr                = local.cidr.shared
  onprem_cidr                = local.cidr.onprem
  client_vpn_cidr            = local.cidr.client_vpn
  nat_per_az                 = var.nat_per_az
  enable_interface_endpoints = var.enable_interface_endpoints
  flow_logs_bucket_arn       = module.logging.central_bucket_arn
  flow_logs_log_group_arn    = module.logging.flow_logs_log_group_arn
  flow_logs_role_arn         = module.logging.flow_logs_role_arn
  alb_logs_bucket            = module.logging.alb_logs_bucket_name
  origin_verify_secret       = random_password.origin_verify.result
  domain_name                = var.domain_name
  hosted_zone_id             = var.hosted_zone_id
  enable_alb                 = var.enable_alb
  enable_rds                 = var.enable_rds
  enable_store               = var.enable_store
  rds_multi_az               = var.rds_multi_az
  rds_backup_retention_days  = var.rds_backup_retention_days
  rds_max_allocated_storage  = var.rds_max_allocated_storage
  app_instance_count         = var.app_instance_count
  enable_drill_instance      = var.enable_drill_instance
}

module "hybrid" {
  source                       = "../../modules/hybrid-connectivity"
  name_prefix                  = local.name_prefix
  account_id                   = local.account_id
  azs                          = local.azs
  workload_vpc_id              = module.vpc_core.vpc_id
  workload_cidr                = local.cidr.workload
  workload_app_subnet_ids      = module.vpc_core.app_subnet_ids
  workload_app_route_table_ids = module.vpc_core.app_route_table_ids
  workload_public_subnet_ids   = module.vpc_core.public_subnet_ids
  shared_cidr                  = local.cidr.shared
  partner_cidr                 = local.cidr.partner
  onprem_cidr                  = local.cidr.onprem
  client_vpn_cidr              = local.cidr.client_vpn
  instance_profile_name        = module.vpc_core.instance_profile_name
  flow_logs_bucket_arn         = module.logging.central_bucket_arn
  kms_key_arn                  = module.logging.kms_key_arn
  enable_transit_gateway       = var.enable_transit_gateway
  vpn_mode                     = var.vpn_mode
  enable_privatelink           = var.enable_privatelink
  enable_vpc_peering           = var.enable_vpc_peering
  enable_client_vpn            = var.enable_client_vpn
  enable_test_instances        = var.enable_test_instances
}

# ---------------------------------------------------------------- Edge
module "edge" {
  count  = var.enable_alb && var.enable_edge ? 1 : 0
  source = "../../modules/edge-security"
  providers = {
    aws           = aws
    aws.us_east_1 = aws.us_east_1
  }
  name_prefix          = local.name_prefix
  account_id           = local.account_id
  alb_origin_domain    = module.vpc_core.origin_domain
  alb_origin_https     = module.vpc_core.origin_https
  origin_verify_secret = random_password.origin_verify.result
  domain_name          = var.domain_name
  hosted_zone_id       = var.hosted_zone_id
  log_retention_days   = var.log_retention_days
}

# ---------------------------------------------------------------- Detection and response
module "detection" {
  source                    = "../../modules/detection-response"
  name_prefix               = local.name_prefix
  account_id                = local.account_id
  region                    = var.region
  kms_key_arn               = module.logging.kms_key_arn
  alert_emails              = var.alert_emails
  cloudtrail_log_group_name = module.logging.cloudtrail_log_group_name
  vpc_ids                   = merge({ workload = module.vpc_core.vpc_id }, module.hybrid.vpc_ids)
  lambda_source_dir         = "${local.repo_root}/lambda/isolate-instance"
  severity_threshold        = var.guardduty_severity_threshold
  enable_vpn_alarm          = local.vpn_enabled
  vpn_connection_id         = module.hybrid.vpn_connection_id
  findings_source           = var.findings_source
  detector_source_dir       = "${local.repo_root}/lambda/threat-detector"
  flow_logs_log_group_name  = module.logging.flow_logs_log_group_name
  dns_log_vpc_ids           = merge({ workload = module.vpc_core.vpc_id }, module.hybrid.vpc_ids)
  enable_config             = var.enable_config
  config_bucket_name        = module.logging.central_bucket_name
}

# ---------------------------------------------------------------- NileTech security platform
module "platform" {
  source                     = "../../modules/security-platform"
  name_prefix                = local.name_prefix
  account_id                 = local.account_id
  region                     = var.region
  release_zip                = "${path.root}/${var.platform_release_zip}"
  release_version            = var.platform_release_version
  instance_type              = var.platform_instance_type
  subnet_id                  = module.vpc_core.app_subnet_ids[0]
  security_group_id          = module.vpc_core.platform_security_group_id
  kms_key_arn                = module.logging.kms_key_arn
  use_rds                    = var.enable_rds && var.platform_use_rds
  db_host                    = module.vpc_core.rds_address
  db_secret_arn              = module.vpc_core.rds_secret_arn
  guardduty_detector_id      = module.detection.guardduty_detector_id
  event_rule_name            = module.detection.event_rule_name
  lambda_function_name       = module.detection.lambda_function_name
  dlq_name                   = module.detection.dlq_name
  sns_topic_arn              = module.detection.sns_topic_arn
  waf_web_acl_name           = try(module.edge[0].waf_web_acl_name, "")
  waf_web_acl_id             = try(module.edge[0].waf_web_acl_id, "")
  cloudfront_distribution_id = try(module.edge[0].cloudfront_distribution_id, "")
  athena_database            = module.logging.glue_database
  athena_output              = module.logging.athena_output
  findings_source            = var.findings_source
  findings_table             = module.detection.findings_table == "" ? "niletech-findings" : module.detection.findings_table
  platform_users             = var.platform_users
  store_db                   = module.vpc_core.store_db
}

# ---------------------------------------------------------------- Dashboard
module "dashboard" {
  source                     = "../../modules/monitoring-dashboard"
  name_prefix                = local.name_prefix
  region                     = var.region
  alarm_arns                 = module.detection.alarm_arns
  cloudfront_distribution_id = try(module.edge[0].cloudfront_distribution_id, "")
  waf_web_acl_name           = try(module.edge[0].waf_web_acl_name, "")
  alb_arn_suffix             = module.vpc_core.alb_arn_suffix
  target_group_arn_suffix    = module.vpc_core.target_group_arn_suffix
  app_instance_ids           = module.vpc_core.app_instance_ids
  nat_gateway_ids            = module.vpc_core.nat_gateway_ids
  lambda_function_name       = module.detection.lambda_function_name
  dlq_name                   = module.detection.dlq_name
  rds_identifier             = module.vpc_core.rds_identifier
  vpn_connection_id          = module.hybrid.vpn_connection_id
  transit_gateway_id         = module.hybrid.transit_gateway_id
  detector_function_name     = module.detection.detector_function_name
}
