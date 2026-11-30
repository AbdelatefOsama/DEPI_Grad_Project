variable "name_prefix" {
  type = string
}

variable "account_id" {
  type = string
}

variable "region" {
  type = string
}

variable "kms_key_arn" {
  description = "Key that encrypts the alert topic and the playbook logs."
  type        = string
}

variable "alert_emails" {
  description = "Who receives security alerts (each address must confirm the subscription e-mail)."
  type        = list(string)
  default     = []
}

variable "cloudtrail_log_group_name" {
  type = string
}

variable "vpc_ids" {
  description = "VPCs that get a quarantine-sg (name => VPC ID)."
  type        = map(string)
}

variable "lambda_source_dir" {
  type = string
}

variable "severity_threshold" {
  description = "Lowest GuardDuty severity that starts the playbook (FR-30: 7)."
  type        = number
  default     = 7
}

variable "enable_vpn_alarm" {
  type    = bool
  default = false
}

variable "vpn_connection_id" {
  type    = string
  default = ""
}

variable "findings_source" {
  description = "guardduty, or detector where the account plan blocks GuardDuty."
  type        = string
  default     = "guardduty"
  validation {
    condition     = contains(["guardduty", "detector"], var.findings_source)
    error_message = "findings_source must be guardduty or detector."
  }
}

variable "detector_source_dir" {
  type    = string
  default = ""
}

variable "flow_logs_log_group_name" {
  description = "CloudWatch Logs group with the workload VPC flow logs (the detector subscribes to it)."
  type        = string
  default     = ""
}

variable "dns_log_vpc_ids" {
  description = "VPCs whose DNS queries are logged for the detector (name => VPC ID)."
  type        = map(string)
  default     = {}
}

variable "enable_config" {
  description = "AWS Config recorder and compliance rules."
  type        = bool
  default     = true
}

variable "config_bucket_name" {
  type    = string
  default = ""
}
