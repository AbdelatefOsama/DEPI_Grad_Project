variable "name_prefix" {
  type = string
}

variable "account_id" {
  type = string
}

variable "alb_origin_domain" {
  description = "DNS name CloudFront uses to reach the ALB."
  type        = string
}

variable "alb_origin_https" {
  description = "true when the ALB has a certificate (custom domain); otherwise CloudFront reaches it over HTTP."
  type        = bool
}

variable "origin_verify_secret" {
  type      = string
  sensitive = true
}

variable "domain_name" {
  type    = string
  default = ""
}

variable "hosted_zone_id" {
  type    = string
  default = ""
}

variable "waf_rate_limit" {
  description = "Requests per 5 minutes from one IP before WAF blocks it."
  type        = number
  default     = 1000
}

variable "log_retention_days" {
  type    = number
  default = 90
}
