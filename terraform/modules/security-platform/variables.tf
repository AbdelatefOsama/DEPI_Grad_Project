variable "name_prefix" {
  type = string
}

variable "account_id" {
  type = string
}

variable "region" {
  type = string
}

variable "release_zip" {
  description = "Path to niletech-security-platform-<version>.zip on the machine running Terraform."
  type        = string
}

variable "release_version" {
  type    = string
  default = "1.3.0"
}

variable "instance_type" {
  type    = string
  default = "t3.small"
}

variable "subnet_id" {
  type = string
}

variable "security_group_id" {
  type = string
}

variable "kms_key_arn" {
  type = string
}

variable "use_rds" {
  description = "Store the platform data in the RDS database instead of SQLite on the instance."
  type        = bool
  default     = false
}

variable "db_host" {
  type    = string
  default = ""
}

variable "db_secret_arn" {
  type    = string
  default = ""
}

variable "guardduty_detector_id" {
  type = string
}

variable "event_rule_name" {
  type = string
}

variable "lambda_function_name" {
  type = string
}

variable "dlq_name" {
  type = string
}

variable "sns_topic_arn" {
  type = string
}

variable "waf_web_acl_name" {
  type = string
}

variable "waf_web_acl_id" {
  type = string
}

variable "cloudfront_distribution_id" {
  type = string
}

variable "athena_database" {
  type = string
}

variable "athena_output" {
  type = string
}

variable "findings_source" {
  type    = string
  default = "guardduty"
}

variable "findings_table" {
  type    = string
  default = "niletech-findings"
}

variable "platform_users" {
  description = "Platform accounts kept in Terraform: e-mail, name and role. Written to SSM; the platform creates and updates the accounts from it."
  type = list(object({
    email = string
    name  = string
    role  = string
  }))
  default = []
}

variable "store_db" {
  description = "Database and user the platform creates on RDS for the NileTech Store ({ database, user }), or null."
  type = object({
    database = string
    user     = string
  })
  default = null
}
