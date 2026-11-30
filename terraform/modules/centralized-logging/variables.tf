variable "name_prefix" {
  type = string
}

variable "account_id" {
  type = string
}

variable "region" {
  type = string
}

variable "caller_arn" {
  description = "ARN of whoever runs Terraform; they stay able to manage the log buckets."
  type        = string
}

variable "log_admin_arns" {
  description = "Extra IAM principal ARNs (wildcards allowed) allowed to delete or re-configure logs."
  type        = list(string)
  default     = []
}

variable "log_retention_days" {
  description = "How long logs are kept (NFR-08: at least 90)."
  type        = number
  default     = 90
  validation {
    condition     = var.log_retention_days >= 90
    error_message = "NFR-08 requires at least 90 days."
  }
}

variable "force_destroy" {
  description = "Let terraform destroy empty the log buckets. Keep true in the lab, false in production."
  type        = bool
  default     = true
}

variable "queries_dir" {
  description = "Folder with the saved Athena queries (*.sql)."
  type        = string
}

variable "cloudtrail_multi_region" {
  description = "Multi-region trail (CIS 3.1). AWS free-plan projects only allow their own Region: set false there."
  type        = bool
  default     = true
}
