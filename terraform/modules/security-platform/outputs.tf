output "instance_id" {
  value = aws_instance.platform.id
}

output "release_bucket" {
  value = aws_s3_bucket.release.id
}

output "role_name" {
  value = aws_iam_role.platform.name
}

output "users_parameter" {
  value = aws_ssm_parameter.users.name
}

output "users_count" {
  value = length(var.platform_users)
}
