# NileTech threat detector: used instead of Amazon GuardDuty where the account plan blocks it
# (AWS free-plan "projects"). Sources: Route 53 Resolver query logs, VPC Flow Logs, CloudTrail.
# Findings go to DynamoDB (read by the security platform) and, on first sight, to EventBridge
# (the guardduty-high-ec2 rule sends severity >= 7 to isolate-instance).

locals {
  detector = var.findings_source == "detector" ? 1 : 0
}

resource "aws_dynamodb_table" "findings" {
  count        = local.detector
  name         = "${var.name_prefix}-findings"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "Id"

  attribute {
    name = "Id"
    type = "S"
  }

  point_in_time_recovery {
    enabled = true
  }

  server_side_encryption {
    enabled = true
  }
}

# ---------------------------------------------------------------- DNS query logs
resource "aws_cloudwatch_log_group" "dns" {
  count             = local.detector
  name              = "/${var.name_prefix}/dns-query-logs"
  retention_in_days = 90
  kms_key_id        = var.kms_key_arn
}

resource "aws_route53_resolver_query_log_config" "dns" {
  count           = local.detector
  name            = "${var.name_prefix}-dns-query-logs"
  destination_arn = aws_cloudwatch_log_group.dns[0].arn
}

resource "aws_route53_resolver_query_log_config_association" "dns" {
  for_each                     = var.findings_source == "detector" ? var.dns_log_vpc_ids : {}
  resolver_query_log_config_id = aws_route53_resolver_query_log_config.dns[0].id
  resource_id                  = each.value
}

# ---------------------------------------------------------------- Function
resource "aws_cloudwatch_log_group" "detector" {
  count             = local.detector
  name              = "/aws/lambda/threat-detector"
  retention_in_days = 90
  kms_key_id        = var.kms_key_arn
}

resource "aws_iam_role" "detector" {
  count              = local.detector
  name               = "${var.name_prefix}-threat-detector"
  assume_role_policy = data.aws_iam_policy_document.lambda_assume.json
}

data "aws_iam_policy_document" "detector" {
  count = local.detector
  statement {
    sid       = "Logs"
    actions   = ["logs:CreateLogStream", "logs:PutLogEvents"]
    resources = ["${aws_cloudwatch_log_group.detector[0].arn}:*"]
  }
  statement {
    sid       = "Context"
    actions   = ["ec2:DescribeInstances", "ec2:DescribeNetworkInterfaces"]
    resources = ["*"]
  }
  statement {
    sid       = "Findings"
    actions   = ["dynamodb:PutItem", "dynamodb:GetItem", "dynamodb:UpdateItem"]
    resources = [aws_dynamodb_table.findings[0].arn]
  }
  statement {
    sid       = "Announce"
    actions   = ["events:PutEvents"]
    resources = ["arn:${data.aws_partition.current.partition}:events:${var.region}:${var.account_id}:event-bus/default"]
    condition {
      test     = "StringEquals"
      variable = "events:source"
      values   = ["niletech.detector"]
    }
  }
}

resource "aws_iam_role_policy" "detector" {
  count  = local.detector
  name   = "threat-detector"
  role   = aws_iam_role.detector[0].id
  policy = data.aws_iam_policy_document.detector[0].json
}

data "archive_file" "detector" {
  count       = local.detector
  type        = "zip"
  source_file = "${var.detector_source_dir}/handler.py"
  output_path = "${path.root}/.build/threat-detector.zip"
}

resource "aws_lambda_function" "detector" {
  count            = local.detector
  function_name    = "threat-detector"
  description      = "NileTech threat detection from DNS query logs, VPC Flow Logs and CloudTrail (GuardDuty finding format)"
  role             = aws_iam_role.detector[0].arn
  runtime          = "python3.12"
  handler          = "handler.handler"
  filename         = data.archive_file.detector[0].output_path
  source_code_hash = data.archive_file.detector[0].output_base64sha256
  timeout          = 60
  memory_size      = 256

  environment {
    variables = {
      FINDINGS_TABLE = aws_dynamodb_table.findings[0].name
      EVENT_BUS      = "default"
    }
  }

  depends_on = [aws_iam_role_policy.detector, aws_cloudwatch_log_group.detector]
}

# ---------------------------------------------------------------- Inputs
resource "aws_lambda_permission" "detector_logs" {
  count         = local.detector
  statement_id  = "AllowCloudWatchLogs"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.detector[0].function_name
  principal     = "logs.amazonaws.com"
  source_arn    = "arn:${data.aws_partition.current.partition}:logs:${var.region}:${var.account_id}:log-group:*"
}

resource "aws_cloudwatch_log_subscription_filter" "dns" {
  count           = local.detector
  name            = "threat-detector"
  log_group_name  = aws_cloudwatch_log_group.dns[0].name
  filter_pattern  = ""
  destination_arn = aws_lambda_function.detector[0].arn
  depends_on      = [aws_lambda_permission.detector_logs]
}

resource "aws_cloudwatch_log_subscription_filter" "flows" {
  count           = var.findings_source == "detector" && var.flow_logs_log_group_name != "" ? 1 : 0
  name            = "threat-detector"
  log_group_name  = var.flow_logs_log_group_name
  filter_pattern  = ""
  destination_arn = aws_lambda_function.detector[0].arn
  depends_on      = [aws_lambda_permission.detector_logs]
}

# API calls refused while using an EC2 instance's role (the role session name is the instance ID).
resource "aws_cloudwatch_event_rule" "denied_instance_calls" {
  count       = local.detector
  name        = "${var.name_prefix}-denied-instance-calls"
  description = "Refused API calls made with EC2 instance credentials -> threat-detector"
  event_pattern = jsonencode({
    "detail-type" = ["AWS API Call via CloudTrail"]
    detail = {
      errorCode    = [{ prefix = "AccessDenied" }, { suffix = "UnauthorizedOperation" }]
      userIdentity = { type = ["AssumedRole"], principalId = [{ wildcard = "*:i-*" }] }
    }
  })
}

resource "aws_cloudwatch_event_target" "denied_instance_calls" {
  count     = local.detector
  rule      = aws_cloudwatch_event_rule.denied_instance_calls[0].name
  target_id = "threat-detector"
  arn       = aws_lambda_function.detector[0].arn
}

resource "aws_lambda_permission" "detector_events" {
  count         = local.detector
  statement_id  = "AllowEventBridge"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.detector[0].function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.denied_instance_calls[0].arn
}

resource "aws_cloudwatch_metric_alarm" "detector_errors" {
  count               = local.detector
  alarm_name          = "ThreatDetectorErrors"
  alarm_description   = "The threat-detector function failed: findings may be missed."
  namespace           = "AWS/Lambda"
  metric_name         = "Errors"
  dimensions          = { FunctionName = aws_lambda_function.detector[0].function_name }
  statistic           = "Sum"
  period              = 300
  evaluation_periods  = 1
  threshold           = 1
  comparison_operator = "GreaterThanOrEqualToThreshold"
  treat_missing_data  = "notBreaching"
  alarm_actions       = [aws_sns_topic.alerts.arn]
}
