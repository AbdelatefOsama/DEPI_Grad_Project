output "kms_key_arn" {
  value = aws_kms_key.logs.arn
}

output "central_bucket_name" {
  value = aws_s3_bucket.central.id
}

output "central_bucket_arn" {
  description = "Available once the bucket policy that lets CloudTrail and flow logs write is in place."
  value       = aws_s3_bucket.central.arn
  depends_on  = [aws_s3_bucket_policy.central, aws_s3_bucket_server_side_encryption_configuration.central]
}

output "alb_logs_bucket_name" {
  value      = aws_s3_bucket.alb.id
  depends_on = [aws_s3_bucket_policy.alb]
}

output "cloudtrail_name" {
  value = aws_cloudtrail.this.name
}

output "cloudtrail_log_group_name" {
  value = aws_cloudwatch_log_group.cloudtrail.name
}

output "flow_logs_log_group_arn" {
  value = aws_cloudwatch_log_group.flow_logs.arn
}

output "flow_logs_role_arn" {
  value = aws_iam_role.flow_logs.arn
}

output "glue_database" {
  value = aws_glue_catalog_database.logs.name
}

output "athena_output" {
  value = "s3://${aws_s3_bucket.central.id}/athena-results/"
}

output "flow_logs_log_group_name" {
  value = aws_cloudwatch_log_group.flow_logs.name
}
