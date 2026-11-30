variable "name_prefix" {
  type = string
}

variable "account_id" {
  type = string
}

variable "azs" {
  description = "Two Availability Zones."
  type        = list(string)
}

variable "vpc_cidr" {
  type    = string
  default = "10.10.0.0/16"
}

variable "shared_cidr" {
  type = string
}

variable "onprem_cidr" {
  type = string
}

variable "client_vpn_cidr" {
  type = string
}

variable "nat_per_az" {
  description = "One NAT gateway per AZ (resilient, twice the cost) or one shared NAT gateway."
  type        = bool
  default     = false
}

variable "enable_interface_endpoints" {
  description = "SSM interface endpoints (ssm, ssmmessages, ec2messages)."
  type        = bool
  default     = true
}

variable "endpoint_az_count" {
  description = "In how many AZs the interface endpoints get an ENI (1 halves the cost)."
  type        = number
  default     = 1
}

variable "flow_logs_bucket_arn" {
  type = string
}

variable "flow_logs_log_group_arn" {
  type = string
}

variable "flow_logs_role_arn" {
  type = string
}

variable "alb_logs_bucket" {
  type = string
}

variable "origin_verify_secret" {
  description = "Secret header value CloudFront adds; the ALB rejects requests without it."
  type        = string
  sensitive   = true
}

variable "domain_name" {
  description = "Optional domain in Route 53 (e.g. niletech.example.com). Empty = CloudFront default domain and HTTP to the ALB."
  type        = string
  default     = ""
}

variable "hosted_zone_id" {
  type    = string
  default = ""
}

variable "app_instance_type" {
  type    = string
  default = "t3.micro"
}

variable "app_instance_count" {
  description = "Application servers behind the ALB (2 = one per AZ)."
  type        = number
  default     = 2
}

variable "enable_rds" {
  type    = bool
  default = true
}

variable "rds_instance_class" {
  type    = string
  default = "db.t3.micro"
}

variable "rds_multi_az" {
  type    = bool
  default = false
}

variable "rds_backup_retention_days" {
  description = "Automated backups (days). AWS free-plan accounts allow at most 1."
  type        = number
  default     = 7
}

variable "rds_max_allocated_storage" {
  description = "Storage autoscaling ceiling in GiB; 0 turns autoscaling off (free-plan accounts)."
  type        = number
  default     = 50
}

variable "rds_skip_final_snapshot" {
  type    = bool
  default = true
}

variable "enable_drill_instance" {
  type    = bool
  default = true
}

variable "enable_alb" {
  description = "Internet-facing ALB. New AWS accounts cannot create load balancers until AWS Support verifies them."
  type        = bool
  default     = true
}

variable "enable_store" {
  description = "Run the NileTech Store (Flask) on the app servers, with its data on RDS (IAM database authentication). Needs enable_rds."
  type        = bool
  default     = true
}
