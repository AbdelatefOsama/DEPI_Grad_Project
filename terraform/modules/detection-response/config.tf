# AWS Config: records the security-relevant resources and checks them against managed rules
# (CIS-aligned, NFR-14). Records only the resource types below to keep the cost small.

locals {
  config_types = [
    "AWS::EC2::Instance", "AWS::EC2::SecurityGroup", "AWS::EC2::NetworkAcl", "AWS::EC2::VPC", "AWS::EC2::Subnet",
    "AWS::EC2::RouteTable", "AWS::EC2::Volume", "AWS::S3::Bucket", "AWS::RDS::DBInstance", "AWS::CloudTrail::Trail",
    "AWS::KMS::Key", "AWS::ElasticLoadBalancingV2::LoadBalancer", "AWS::Lambda::Function",
  ]
  config_rules = {
    "restricted-ssh"                    = { id = "INCOMING_SSH_DISABLED", params = null }
    "restricted-common-ports"           = { id = "RESTRICTED_INCOMING_TRAFFIC", params = null }
    "vpc-default-security-group-closed" = { id = "VPC_DEFAULT_SECURITY_GROUP_CLOSED", params = null }
    "vpc-flow-logs-enabled"             = { id = "VPC_FLOW_LOGS_ENABLED", params = null }
    "ec2-imdsv2-check"                  = { id = "EC2_IMDSV2_CHECK", params = null }
    "ec2-instance-no-public-ip"         = { id = "EC2_INSTANCE_NO_PUBLIC_IP", params = null }
    "encrypted-volumes"                 = { id = "ENCRYPTED_VOLUMES", params = null }
    "s3-bucket-public-read-prohibited"  = { id = "S3_BUCKET_PUBLIC_READ_PROHIBITED", params = null }
    "s3-bucket-ssl-requests-only"       = { id = "S3_BUCKET_SSL_REQUESTS_ONLY", params = null }
    "rds-storage-encrypted"             = { id = "RDS_STORAGE_ENCRYPTED", params = null }
    "rds-instance-public-access-check"  = { id = "RDS_INSTANCE_PUBLIC_ACCESS_CHECK", params = null }
    "cloudtrail-enabled"                = { id = "CLOUD_TRAIL_ENABLED", params = null }
    "cloud-trail-log-file-validation"   = { id = "CLOUD_TRAIL_LOG_FILE_VALIDATION_ENABLED", params = null }
    "cloud-trail-encryption-enabled"    = { id = "CLOUD_TRAIL_ENCRYPTION_ENABLED", params = null }
  }
}

data "aws_iam_policy_document" "config_assume" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["config.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "config" {
  count              = var.enable_config ? 1 : 0
  name               = "${var.name_prefix}-config-recorder"
  assume_role_policy = data.aws_iam_policy_document.config_assume.json
}

resource "aws_iam_role_policy_attachment" "config" {
  count      = var.enable_config ? 1 : 0
  role       = aws_iam_role.config[0].name
  policy_arn = "arn:${data.aws_partition.current.partition}:iam::aws:policy/service-role/AWS_ConfigRole"
}

resource "aws_iam_role_policy" "config_delivery" {
  count = var.enable_config ? 1 : 0
  name  = "deliver-to-central-logs"
  role  = aws_iam_role.config[0].id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect    = "Allow"
        Action    = ["s3:PutObject"]
        Resource  = "arn:${data.aws_partition.current.partition}:s3:::${var.config_bucket_name}/AWSLogs/${var.account_id}/Config/*"
        Condition = { StringLike = { "s3:x-amz-acl" = "bucket-owner-full-control" } }
      },
      {
        Effect   = "Allow"
        Action   = ["s3:GetBucketAcl"]
        Resource = "arn:${data.aws_partition.current.partition}:s3:::${var.config_bucket_name}"
      },
      {
        Effect   = "Allow"
        Action   = ["kms:GenerateDataKey", "kms:Decrypt"]
        Resource = var.kms_key_arn
      },
    ]
  })
}

resource "aws_config_configuration_recorder" "this" {
  count    = var.enable_config ? 1 : 0
  name     = "${var.name_prefix}-recorder"
  role_arn = aws_iam_role.config[0].arn

  recording_group {
    all_supported                 = false
    include_global_resource_types = false
    resource_types                = local.config_types
  }
}

resource "aws_config_delivery_channel" "this" {
  count          = var.enable_config ? 1 : 0
  name           = "${var.name_prefix}-delivery"
  s3_bucket_name = var.config_bucket_name
  depends_on     = [aws_config_configuration_recorder.this, aws_iam_role_policy.config_delivery]
}

resource "aws_config_configuration_recorder_status" "this" {
  count      = var.enable_config ? 1 : 0
  name       = aws_config_configuration_recorder.this[0].name
  is_enabled = true
  depends_on = [aws_config_delivery_channel.this]
}

resource "aws_config_config_rule" "managed" {
  for_each = var.enable_config ? local.config_rules : {}
  name     = each.key

  source {
    owner             = "AWS"
    source_identifier = each.value.id
  }

  depends_on = [aws_config_configuration_recorder_status.this]
}
