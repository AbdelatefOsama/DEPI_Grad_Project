variable "name_prefix" {
  type = string
}

variable "region" {
  type = string
}

variable "alarm_arns" {
  type = list(string)
}

variable "cloudfront_distribution_id" {
  type = string
}

variable "waf_web_acl_name" {
  type = string
}

variable "alb_arn_suffix" {
  type = string
}

variable "target_group_arn_suffix" {
  type = string
}

variable "app_instance_ids" {
  type = list(string)
}

variable "nat_gateway_ids" {
  type = list(string)
}

variable "lambda_function_name" {
  type = string
}

variable "dlq_name" {
  type = string
}

variable "rds_identifier" {
  type    = string
  default = ""
}

variable "vpn_connection_id" {
  type    = string
  default = ""
}

variable "transit_gateway_id" {
  type    = string
  default = ""
}

variable "detector_function_name" {
  type    = string
  default = ""
}
