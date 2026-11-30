# Account-wide controls checked by the platform's compliance page (CIS AWS Foundations v3.0)
# and the cost guard-rail required by FR-23 / NFR-12. Applied once from environments/account and
# never destroyed with the lab, so tearing the lab down does not weaken the account.

terraform {
  required_providers {
    aws = { source = "hashicorp/aws" }
  }
}

# CIS 2.1.4 - S3 Block Public Access for the whole account
resource "aws_s3_account_public_access_block" "this" {
  block_public_acls       = true
  ignore_public_acls      = true
  block_public_policy     = true
  restrict_public_buckets = true
}

# CIS 2.2.1 - every new EBS volume and snapshot is encrypted
resource "aws_ebs_encryption_by_default" "this" {
  enabled = true
}

# CIS 1.8 / 1.9 - password policy for IAM users with a console password
resource "aws_iam_account_password_policy" "this" {
  minimum_password_length        = 14
  require_lowercase_characters   = true
  require_uppercase_characters   = true
  require_numbers                = true
  require_symbols                = true
  allow_users_to_change_password = true
  password_reuse_prevention      = 24
  max_password_age               = 90
}

# FR-23 - monthly budget with e-mail alerts at 80 % actual and 100 % forecast
resource "aws_budgets_budget" "monthly" {
  count        = length(var.budget_emails) > 0 ? 1 : 0
  name         = "${var.name_prefix}-monthly"
  budget_type  = "COST"
  limit_amount = tostring(var.monthly_budget_usd)
  limit_unit   = "USD"
  time_unit    = "MONTHLY"

  notification {
    comparison_operator        = "GREATER_THAN"
    threshold                  = 80
    threshold_type             = "PERCENTAGE"
    notification_type          = "ACTUAL"
    subscriber_email_addresses = var.budget_emails
  }

  notification {
    comparison_operator        = "GREATER_THAN"
    threshold                  = 100
    threshold_type             = "PERCENTAGE"
    notification_type          = "FORECASTED"
    subscriber_email_addresses = var.budget_emails
  }
}
