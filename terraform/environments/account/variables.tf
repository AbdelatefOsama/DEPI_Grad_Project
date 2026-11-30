variable "region" {
  type    = string
  default = "eu-north-1"
}

variable "expected_account_id" {
  type    = string
  default = "048364544950"
}

variable "budget_emails" {
  description = "Who receives the budget alerts (80 % actual, 100 % forecast)."
  type        = list(string)
}

variable "monthly_budget_usd" {
  type    = number
  default = 20
}
