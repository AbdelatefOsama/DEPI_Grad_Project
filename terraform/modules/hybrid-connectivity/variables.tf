variable "name_prefix" {
  type = string
}

variable "account_id" {
  type = string
}

variable "azs" {
  type = list(string)
}

variable "workload_vpc_id" {
  type = string
}

variable "workload_cidr" {
  type = string
}

variable "workload_app_subnet_ids" {
  type = list(string)
}

variable "workload_app_route_table_ids" {
  type = list(string)
}

variable "shared_cidr" {
  type    = string
  default = "10.20.0.0/16"
}

variable "partner_cidr" {
  type    = string
  default = "10.30.0.0/16"
}

variable "onprem_cidr" {
  type    = string
  default = "172.16.0.0/16"
}

variable "client_vpn_cidr" {
  type    = string
  default = "10.100.0.0/22"
}

variable "instance_profile_name" {
  description = "Instance profile with AmazonSSMManagedInstanceCore for the test instances."
  type        = string
}

variable "flow_logs_bucket_arn" {
  type = string
}

variable "kms_key_arn" {
  type = string
}

variable "enable_transit_gateway" {
  type    = bool
  default = true
}

variable "vpn_mode" {
  description = "aws = Site-to-Site VPN on the Transit Gateway; strongswan = self-managed IPsec between two strongSwan routers (accounts whose plan blocks Site-to-Site VPN); none."
  type        = string
  default     = "aws"
  validation {
    condition     = contains(["aws", "strongswan", "none"], var.vpn_mode)
    error_message = "vpn_mode must be aws, strongswan or none."
  }
}

variable "workload_public_subnet_ids" {
  description = "Public subnets of the workload VPC (the self-managed VPN gateway goes there)."
  type        = list(string)
  default     = []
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

variable "enable_test_instances" {
  description = "Shared internal API, partner client and on-prem legacy server (3 x t3.micro). New accounts are limited to 8 vCPUs (4 instances) until AWS raises the quota."
  type        = bool
  default     = true
}
