# Account-wide baseline. Apply once, before the lab, and keep it: the lab is destroyed after every
# session, the account settings and the budget are not.

provider "aws" {
  region = var.region
  default_tags {
    tags = { Project = "NileTech", Environment = "account", ManagedBy = "Terraform" }
  }
}

data "aws_caller_identity" "current" {}

resource "terraform_data" "account_guard" {
  input = data.aws_caller_identity.current.account_id
  lifecycle {
    precondition {
      condition     = data.aws_caller_identity.current.account_id == var.expected_account_id
      error_message = "These AWS credentials belong to account ${data.aws_caller_identity.current.account_id}, not ${var.expected_account_id}."
    }
  }
}

module "baseline" {
  source             = "../../modules/account-baseline"
  name_prefix        = "niletech"
  monthly_budget_usd = var.monthly_budget_usd
  budget_emails      = var.budget_emails
  depends_on         = [terraform_data.account_guard]
}
