# ---------------------------------------------------------------- Account
variable "region" {
  type    = string
  default = "eu-north-1"
}

variable "expected_account_id" {
  description = "Terraform refuses to run against any other account."
  type        = string
  default     = "048364544950"
}

variable "owner" {
  description = "Value of the Owner tag on every resource."
  type        = string
  default     = "DEPI-AWS-Security-Team"
}

variable "alert_emails" {
  description = "Security alerts (SNS) go here. Each address gets a confirmation e-mail."
  type        = list(string)
}

variable "log_retention_days" {
  type    = number
  default = 90
}

variable "log_admin_arns" {
  description = "Extra principals (besides whoever runs Terraform and root) allowed to delete logs."
  type        = list(string)
  default     = []
}

# ---------------------------------------------------------------- Optional domain (Route 53)
variable "domain_name" {
  description = "A domain with a public hosted zone in this account, e.g. niletech-lab.com. Empty = use the CloudFront domain."
  type        = string
  default     = ""
}

variable "hosted_zone_id" {
  type    = string
  default = ""
}

# ---------------------------------------------------------------- Public website
variable "enable_alb" {
  description = "Internet-facing ALB in front of the app servers. New AWS accounts need AWS Support to verify them first."
  type        = bool
  default     = true
}

variable "enable_edge" {
  description = "CloudFront + WAF + private S3 origin (needs enable_alb). New AWS accounts need AWS Support to verify them first."
  type        = bool
  default     = true
}

# ---------------------------------------------------------------- Switches for billed-by-the-hour services
variable "nat_per_az" {
  description = "Two NAT gateways (one per AZ) instead of one."
  type        = bool
  default     = false
}

variable "enable_interface_endpoints" {
  type    = bool
  default = true
}

variable "enable_rds" {
  type    = bool
  default = true
}

variable "rds_multi_az" {
  type    = bool
  default = false
}

variable "rds_backup_retention_days" {
  description = "AWS free-plan accounts allow at most 1."
  type        = number
  default     = 7
}

variable "rds_max_allocated_storage" {
  description = "Storage autoscaling ceiling (GiB); 0 = off (free-plan accounts)."
  type        = number
  default     = 50
}

variable "app_instance_count" {
  description = "Application servers behind the ALB."
  type        = number
  default     = 2
}

variable "enable_test_instances" {
  description = "Shared API, partner client and legacy server used by the connectivity tests (3 x t3.micro)."
  type        = bool
  default     = true
}

variable "enable_transit_gateway" {
  type    = bool
  default = true
}

variable "vpn_mode" {
  description = "aws = AWS Site-to-Site VPN on the Transit Gateway; strongswan = self-managed IPsec (accounts that block Site-to-Site VPN); none."
  type        = string
  default     = "aws"
}

variable "enable_privatelink" {
  type    = bool
  default = true
}

variable "enable_vpc_peering" {
  type    = bool
  default = true
}

variable "enable_client_vpn" {
  type    = bool
  default = false
}

variable "enable_drill_instance" {
  type    = bool
  default = true
}

# ---------------------------------------------------------------- Security platform
variable "platform_release_zip" {
  description = "Path to the platform release zip (relative to this folder)."
  type        = string
  default     = "../../../release/niletech-security-platform-1.3.0.zip"
}

variable "platform_release_version" {
  type    = string
  default = "1.3.0"
}

variable "platform_users" {
  description = "Platform accounts kept in Terraform (put them in users.auto.tfvars). Each gets an account with this role; the role can then only be changed here."
  type = list(object({
    email = string
    name  = string
    role  = string
  }))
  default = []

  validation {
    condition     = alltrue([for u in var.platform_users : contains(["admin", "analyst", "responder", "network", "auditor"], lower(trimspace(u.role)))])
    error_message = "Each role must be one of: admin, analyst, responder, network, auditor."
  }
  validation {
    condition     = alltrue([for u in var.platform_users : can(regex("^[^@[:space:]]+@[^@[:space:]]+[.][^@[:space:]]+$", trimspace(u.email)))])
    error_message = "Each email must be an e-mail address, e.g. sara@example.com."
  }
  validation {
    condition     = length(distinct([for u in var.platform_users : lower(trimspace(u.email))])) == length(var.platform_users)
    error_message = "An e-mail is listed twice in platform_users."
  }
}

variable "platform_instance_type" {
  type    = string
  default = "t3.small"
}

variable "platform_use_rds" {
  description = "Keep the platform's users, incidents and audit log in RDS (needs enable_rds)."
  type        = bool
  default     = true
}

variable "findings_source" {
  description = "guardduty, or detector on accounts whose plan blocks GuardDuty (AWS free-plan projects)."
  type        = string
  default     = "guardduty"
}

variable "enable_config" {
  description = "AWS Config recorder and managed compliance rules."
  type        = bool
  default     = true
}

variable "cloudtrail_multi_region" {
  description = "Multi-region trail (CIS 3.1). AWS free-plan projects only allow their own Region: set false there."
  type        = bool
  default     = true
}

variable "guardduty_severity_threshold" {
  type    = number
  default = 7
}

variable "enable_store" {
  description = "NileTech Store on the app servers (register, sign in, catalogue, cart, orders), data on RDS. Needs enable_rds and platform_use_rds."
  type        = bool
  default     = true
}
