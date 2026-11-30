variable "name_prefix" {
  type = string
}

variable "monthly_budget_usd" {
  type    = number
  default = 20
}

variable "budget_emails" {
  description = "Who receives budget alerts. Empty list = no budget."
  type        = list(string)
  default     = []
}
