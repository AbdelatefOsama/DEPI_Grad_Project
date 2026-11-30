output "guardduty_detector_id" {
  value = var.findings_source == "guardduty" ? aws_guardduty_detector.this[0].id : ""
}

output "detector_function_name" {
  value = var.findings_source == "detector" ? aws_lambda_function.detector[0].function_name : ""
}

output "findings_table" {
  value = var.findings_source == "detector" ? aws_dynamodb_table.findings[0].name : ""
}

output "sns_topic_arn" {
  value = aws_sns_topic.alerts.arn
}

output "lambda_function_name" {
  value = aws_lambda_function.isolate.function_name
}

output "event_rule_name" {
  value = aws_cloudwatch_event_rule.guardduty.name
}

output "dlq_name" {
  value = aws_sqs_queue.dlq.name
}

output "quarantine_security_group_ids" {
  value = { for k, g in aws_security_group.quarantine : k => g.id }
}

output "alarm_arns" {
  value = concat(
    [for a in aws_cloudwatch_metric_alarm.cis : a.arn],
    [aws_cloudwatch_metric_alarm.lambda_errors.arn, aws_cloudwatch_metric_alarm.dlq.arn],
    aws_cloudwatch_metric_alarm.vpn_tunnel[*].arn,
    aws_cloudwatch_metric_alarm.detector_errors[*].arn,
  )
}
