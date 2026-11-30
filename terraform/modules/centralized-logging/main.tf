# FR-17, FR-24..FR-27, NFR-08, NFR-16: one encrypted, tamper-resistant log store, CloudTrail,
# CloudWatch Logs, and Glue/Athena tables with saved queries.

terraform {
  required_providers {
    aws = { source = "hashicorp/aws" }
  }
}

locals {
  bucket_name   = "${var.name_prefix}-central-logs-${var.account_id}"
  alb_bucket    = "${var.name_prefix}-alb-logs-${var.account_id}"
  trail_name    = "${var.name_prefix}-trail"
  trail_arn     = "arn:aws:cloudtrail:${var.region}:${var.account_id}:trail/${local.trail_name}"
  log_group_arn = "arn:aws:logs:${var.region}:${var.account_id}:log-group:*"

  # Who may delete or re-configure logs. Everyone else is denied by the bucket policy (NFR-16).
  # An assumed-role ARN (sts) is turned into a pattern that matches the role, with or without a path (SSO roles have one).
  caller_admin = replace(var.caller_arn, "/^arn:aws:sts::(\\d+):assumed-role\\/([^\\/]+)\\/.*$/", "arn:aws:iam::$1:role/*$2")
  log_admins   = distinct(concat(["arn:aws:iam::${var.account_id}:root", local.caller_admin], var.log_admin_arns))
}

data "aws_elb_service_account" "this" {}

# ---------------------------------------------------------------- KMS
data "aws_iam_policy_document" "kms" {
  statement {
    sid       = "AccountAdministration"
    actions   = ["kms:*"]
    resources = ["*"]
    principals {
      type        = "AWS"
      identifiers = ["arn:aws:iam::${var.account_id}:root"]
    }
  }
  statement {
    sid       = "CloudTrailEncrypt"
    actions   = ["kms:GenerateDataKey*"]
    resources = ["*"]
    principals {
      type        = "Service"
      identifiers = ["cloudtrail.amazonaws.com"]
    }
    condition {
      test     = "StringLike"
      variable = "kms:EncryptionContext:aws:cloudtrail:arn"
      values   = ["arn:aws:cloudtrail:*:${var.account_id}:trail/*"]
    }
    condition {
      test     = "StringEquals"
      variable = "aws:SourceArn"
      values   = [local.trail_arn]
    }
  }
  statement {
    sid       = "CloudTrailDescribe"
    actions   = ["kms:DescribeKey"]
    resources = ["*"]
    principals {
      type        = "Service"
      identifiers = ["cloudtrail.amazonaws.com"]
    }
  }
  statement {
    sid       = "CloudWatchLogs"
    actions   = ["kms:Encrypt*", "kms:Decrypt*", "kms:ReEncrypt*", "kms:GenerateDataKey*", "kms:Describe*"]
    resources = ["*"]
    principals {
      type        = "Service"
      identifiers = ["logs.${var.region}.amazonaws.com"]
    }
    condition {
      test     = "ArnLike"
      variable = "kms:EncryptionContext:aws:logs:arn"
      values   = [local.log_group_arn]
    }
  }
  statement {
    sid       = "FlowLogDelivery"
    actions   = ["kms:Encrypt", "kms:Decrypt", "kms:ReEncrypt*", "kms:GenerateDataKey*", "kms:DescribeKey"]
    resources = ["*"]
    principals {
      type        = "Service"
      identifiers = ["delivery.logs.amazonaws.com"]
    }
    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [var.account_id]
    }
  }
  statement {
    sid       = "AlarmAndEventPublishers"
    actions   = ["kms:Decrypt", "kms:GenerateDataKey*"]
    resources = ["*"]
    principals {
      type        = "Service"
      identifiers = ["cloudwatch.amazonaws.com", "events.amazonaws.com"]
    }
  }
}

resource "aws_kms_key" "logs" {
  description             = "NileTech logs, alerts and audit data"
  enable_key_rotation     = true
  deletion_window_in_days = 7
  policy                  = data.aws_iam_policy_document.kms.json
}

resource "aws_kms_alias" "logs" {
  name          = "alias/${var.name_prefix}-security"
  target_key_id = aws_kms_key.logs.key_id
}

# ---------------------------------------------------------------- Central log bucket (FR-25)
resource "aws_s3_bucket" "central" {
  bucket        = local.bucket_name
  force_destroy = var.force_destroy
}

resource "aws_s3_bucket_ownership_controls" "central" {
  bucket = aws_s3_bucket.central.id
  rule {
    object_ownership = "BucketOwnerEnforced"
  }
}

resource "aws_s3_bucket_public_access_block" "central" {
  bucket                  = aws_s3_bucket.central.id
  block_public_acls       = true
  ignore_public_acls      = true
  block_public_policy     = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_versioning" "central" {
  bucket = aws_s3_bucket.central.id
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "central" {
  bucket = aws_s3_bucket.central.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm     = "aws:kms"
      kms_master_key_id = aws_kms_key.logs.arn
    }
    bucket_key_enabled = true
  }
}

resource "aws_s3_bucket_lifecycle_configuration" "central" {
  bucket = aws_s3_bucket.central.id

  rule {
    id     = "athena-results"
    status = "Enabled"
    filter {
      prefix = "athena-results/"
    }
    expiration {
      days = 7
    }
    noncurrent_version_expiration {
      noncurrent_days = 1
    }
  }

  rule {
    id     = "retain-logs"
    status = "Enabled"
    filter {
      prefix = "AWSLogs/"
    }
    expiration {
      days = var.log_retention_days
    }
    noncurrent_version_expiration {
      noncurrent_days = 7
    }
    abort_incomplete_multipart_upload {
      days_after_initiation = 7
    }
  }
}

data "aws_iam_policy_document" "central" {
  statement {
    sid       = "TLSOnly"
    effect    = "Deny"
    actions   = ["s3:*"]
    resources = [aws_s3_bucket.central.arn, "${aws_s3_bucket.central.arn}/*"]
    principals {
      type        = "*"
      identifiers = ["*"]
    }
    condition {
      test     = "Bool"
      variable = "aws:SecureTransport"
      values   = ["false"]
    }
  }

  statement {
    sid       = "DenyLogTamperingExceptAdmins"
    effect    = "Deny"
    actions   = ["s3:DeleteObject", "s3:DeleteObjectVersion", "s3:PutLifecycleConfiguration", "s3:PutBucketVersioning", "s3:PutEncryptionConfiguration"]
    resources = [aws_s3_bucket.central.arn, "${aws_s3_bucket.central.arn}/*"]
    principals {
      type        = "*"
      identifiers = ["*"]
    }
    condition {
      test     = "StringNotLike"
      variable = "aws:PrincipalArn"
      values   = local.log_admins
    }
  }

  statement {
    sid       = "CloudTrailAclCheck"
    actions   = ["s3:GetBucketAcl"]
    resources = [aws_s3_bucket.central.arn]
    principals {
      type        = "Service"
      identifiers = ["cloudtrail.amazonaws.com"]
    }
    condition {
      test     = "StringEquals"
      variable = "aws:SourceArn"
      values   = [local.trail_arn]
    }
  }

  statement {
    sid       = "CloudTrailWrite"
    actions   = ["s3:PutObject"]
    resources = ["${aws_s3_bucket.central.arn}/AWSLogs/${var.account_id}/*"]
    principals {
      type        = "Service"
      identifiers = ["cloudtrail.amazonaws.com"]
    }
    condition {
      test     = "StringEquals"
      variable = "s3:x-amz-acl"
      values   = ["bucket-owner-full-control"]
    }
    condition {
      test     = "StringEquals"
      variable = "aws:SourceArn"
      values   = [local.trail_arn]
    }
  }

  statement {
    sid       = "FlowLogsAclCheck"
    actions   = ["s3:GetBucketAcl", "s3:ListBucket"]
    resources = [aws_s3_bucket.central.arn]
    principals {
      type        = "Service"
      identifiers = ["delivery.logs.amazonaws.com"]
    }
    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [var.account_id]
    }
  }

  statement {
    sid       = "FlowLogsWrite"
    actions   = ["s3:PutObject"]
    resources = ["${aws_s3_bucket.central.arn}/AWSLogs/${var.account_id}/*"]
    principals {
      type        = "Service"
      identifiers = ["delivery.logs.amazonaws.com"]
    }
    condition {
      test     = "StringEquals"
      variable = "s3:x-amz-acl"
      values   = ["bucket-owner-full-control"]
    }
    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [var.account_id]
    }
  }
}

resource "aws_s3_bucket_policy" "central" {
  bucket     = aws_s3_bucket.central.id
  policy     = data.aws_iam_policy_document.central.json
  depends_on = [aws_s3_bucket_public_access_block.central]
}

# ---------------------------------------------------------------- ALB access logs (FR-26)
# Elastic Load Balancing can only write to buckets encrypted with SSE-S3, so ALB logs have their own bucket.
resource "aws_s3_bucket" "alb" {
  bucket        = local.alb_bucket
  force_destroy = var.force_destroy
}

resource "aws_s3_bucket_ownership_controls" "alb" {
  bucket = aws_s3_bucket.alb.id
  rule {
    object_ownership = "BucketOwnerEnforced"
  }
}

resource "aws_s3_bucket_public_access_block" "alb" {
  bucket                  = aws_s3_bucket.alb.id
  block_public_acls       = true
  ignore_public_acls      = true
  block_public_policy     = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_versioning" "alb" {
  bucket = aws_s3_bucket.alb.id
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "alb" {
  bucket = aws_s3_bucket.alb.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

resource "aws_s3_bucket_lifecycle_configuration" "alb" {
  bucket = aws_s3_bucket.alb.id
  rule {
    id     = "retain-logs"
    status = "Enabled"
    filter {}
    expiration {
      days = var.log_retention_days
    }
    noncurrent_version_expiration {
      noncurrent_days = 7
    }
  }
}

data "aws_iam_policy_document" "alb" {
  statement {
    sid       = "TLSOnly"
    effect    = "Deny"
    actions   = ["s3:*"]
    resources = [aws_s3_bucket.alb.arn, "${aws_s3_bucket.alb.arn}/*"]
    principals {
      type        = "*"
      identifiers = ["*"]
    }
    condition {
      test     = "Bool"
      variable = "aws:SecureTransport"
      values   = ["false"]
    }
  }
  statement {
    sid       = "DenyLogTamperingExceptAdmins"
    effect    = "Deny"
    actions   = ["s3:DeleteObject", "s3:DeleteObjectVersion", "s3:PutLifecycleConfiguration"]
    resources = [aws_s3_bucket.alb.arn, "${aws_s3_bucket.alb.arn}/*"]
    principals {
      type        = "*"
      identifiers = ["*"]
    }
    condition {
      test     = "StringNotLike"
      variable = "aws:PrincipalArn"
      values   = local.log_admins
    }
  }
  statement {
    sid       = "ElbAccountWrite"
    actions   = ["s3:PutObject"]
    resources = ["${aws_s3_bucket.alb.arn}/AWSLogs/${var.account_id}/*"]
    principals {
      type        = "AWS"
      identifiers = [data.aws_elb_service_account.this.arn]
    }
  }
  statement {
    sid       = "ElbLogDeliveryWrite"
    actions   = ["s3:PutObject"]
    resources = ["${aws_s3_bucket.alb.arn}/AWSLogs/${var.account_id}/*"]
    principals {
      type        = "Service"
      identifiers = ["logdelivery.elasticloadbalancing.amazonaws.com"]
    }
  }
}

resource "aws_s3_bucket_policy" "alb" {
  bucket     = aws_s3_bucket.alb.id
  policy     = data.aws_iam_policy_document.alb.json
  depends_on = [aws_s3_bucket_public_access_block.alb]
}

# ---------------------------------------------------------------- CloudTrail (FR-24)
resource "aws_cloudwatch_log_group" "cloudtrail" {
  name              = "/${var.name_prefix}/cloudtrail"
  retention_in_days = var.log_retention_days
  kms_key_id        = aws_kms_key.logs.arn
}

data "aws_iam_policy_document" "cloudtrail_assume" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["cloudtrail.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "cloudtrail" {
  name               = "${var.name_prefix}-cloudtrail-to-logs"
  assume_role_policy = data.aws_iam_policy_document.cloudtrail_assume.json
}

resource "aws_iam_role_policy" "cloudtrail" {
  name = "write-trail-log-group"
  role = aws_iam_role.cloudtrail.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["logs:CreateLogStream", "logs:PutLogEvents"]
      Resource = "${aws_cloudwatch_log_group.cloudtrail.arn}:*"
    }]
  })
}

resource "aws_cloudtrail" "this" {
  name                          = local.trail_name
  s3_bucket_name                = aws_s3_bucket.central.id
  include_global_service_events = true
  is_multi_region_trail         = var.cloudtrail_multi_region
  enable_log_file_validation    = true
  kms_key_id                    = aws_kms_key.logs.arn
  cloud_watch_logs_group_arn    = "${aws_cloudwatch_log_group.cloudtrail.arn}:*"
  cloud_watch_logs_role_arn     = aws_iam_role.cloudtrail.arn

  depends_on = [aws_s3_bucket_policy.central, aws_iam_role_policy.cloudtrail]
}

# ---------------------------------------------------------------- Flow logs to CloudWatch Logs (FR-17)
resource "aws_cloudwatch_log_group" "flow_logs" {
  name              = "/${var.name_prefix}/vpc-flow-logs"
  retention_in_days = var.log_retention_days
  kms_key_id        = aws_kms_key.logs.arn
}

data "aws_iam_policy_document" "flow_assume" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["vpc-flow-logs.amazonaws.com"]
    }
    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [var.account_id]
    }
  }
}

resource "aws_iam_role" "flow_logs" {
  name               = "${var.name_prefix}-flow-logs-to-cloudwatch"
  assume_role_policy = data.aws_iam_policy_document.flow_assume.json
}

resource "aws_iam_role_policy" "flow_logs" {
  name = "write-flow-log-group"
  role = aws_iam_role.flow_logs.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["logs:CreateLogStream", "logs:PutLogEvents", "logs:DescribeLogGroups", "logs:DescribeLogStreams"]
      Resource = ["${aws_cloudwatch_log_group.flow_logs.arn}", "${aws_cloudwatch_log_group.flow_logs.arn}:*"]
    }]
  })
}

# Rejected flows as a metric for the dashboard (FR-34)
resource "aws_cloudwatch_log_metric_filter" "rejected_flows" {
  name           = "RejectedFlows"
  log_group_name = aws_cloudwatch_log_group.flow_logs.name
  pattern        = "[version, account, eni, source, destination, srcport, destport, protocol, packets, bytes, windowstart, windowend, action=\"REJECT\", flowlogstatus]"
  metric_transformation {
    name          = "RejectedFlows"
    namespace     = "NileTech/Network"
    value         = "1"
    default_value = "0"
  }
}

# ---------------------------------------------------------------- Default VPC (CIS 3.7 / 5.4)
# The default VPC (if the account still has one) also gets flow logs and an empty default SG
data "aws_vpcs" "default" {
  filter {
    name   = "isDefault"
    values = ["true"]
  }
}

resource "aws_flow_log" "default_vpc" {
  for_each                 = toset(data.aws_vpcs.default.ids)
  vpc_id                   = each.value
  traffic_type             = "ALL"
  log_destination_type     = "s3"
  log_destination          = aws_s3_bucket.central.arn
  max_aggregation_interval = 60
  tags                     = { Name = "${var.name_prefix}-default-vpc-flow-logs" }
  depends_on               = [aws_s3_bucket_policy.central]
}

resource "aws_default_security_group" "default_vpc" {
  for_each = toset(data.aws_vpcs.default.ids)
  vpc_id   = each.value
  # No ingress or egress blocks: Terraform removes every rule from the default group.
  tags = { Name = "default (locked by Terraform)" }
}

# ---------------------------------------------------------------- Glue / Athena (FR-18, FR-27)
resource "aws_glue_catalog_database" "logs" {
  name        = "${var.name_prefix}_logs"
  description = "VPC Flow Logs and CloudTrail in the central log bucket"
}

locals {
  flow_location  = "s3://${local.bucket_name}/AWSLogs/${var.account_id}/vpcflowlogs/${var.region}/"
  trail_location = "s3://${local.bucket_name}/AWSLogs/${var.account_id}/CloudTrail/${var.region}/"
  projection = {
    "projection.enabled"           = "true"
    "projection.day.type"          = "date"
    "projection.day.format"        = "yyyy/MM/dd"
    "projection.day.range"         = "2026/01/01,NOW"
    "projection.day.interval"      = "1"
    "projection.day.interval.unit" = "DAYS"
  }
  flow_columns = [
    ["version", "int"], ["account_id", "string"], ["interface_id", "string"], ["srcaddr", "string"],
    ["dstaddr", "string"], ["srcport", "int"], ["dstport", "int"], ["protocol", "bigint"], ["packets", "bigint"],
    ["bytes", "bigint"], ["start", "bigint"], ["end", "bigint"], ["action", "string"], ["log_status", "string"],
  ]
  trail_columns = [
    ["eventversion", "string"],
    ["useridentity", "struct<type:string,principalid:string,arn:string,accountid:string,invokedby:string,accesskeyid:string,username:string,sessioncontext:struct<attributes:struct<mfaauthenticated:string,creationdate:string>,sessionissuer:struct<type:string,principalid:string,arn:string,accountid:string,username:string>>>"],
    ["eventtime", "string"], ["eventsource", "string"], ["eventname", "string"], ["awsregion", "string"],
    ["sourceipaddress", "string"], ["useragent", "string"], ["errorcode", "string"], ["errormessage", "string"],
    ["requestparameters", "string"], ["responseelements", "string"], ["additionaleventdata", "string"],
    ["requestid", "string"], ["eventid", "string"], ["readonly", "string"],
    ["resources", "array<struct<arn:string,accountid:string,type:string>>"], ["eventtype", "string"],
    ["apiversion", "string"], ["recipientaccountid", "string"], ["serviceeventdetails", "string"],
    ["sharedeventid", "string"], ["vpcendpointid", "string"],
  ]
}

resource "aws_glue_catalog_table" "flow_logs" {
  name          = "vpc_flow_logs"
  database_name = aws_glue_catalog_database.logs.name
  table_type    = "EXTERNAL_TABLE"
  parameters = merge(local.projection, {
    "EXTERNAL"                  = "TRUE"
    "skip.header.line.count"    = "1"
    "storage.location.template" = "${local.flow_location}$${day}"
  })

  partition_keys {
    name = "day"
    type = "string"
  }

  storage_descriptor {
    location      = local.flow_location
    input_format  = "org.apache.hadoop.mapred.TextInputFormat"
    output_format = "org.apache.hadoop.hive.ql.io.HiveIgnoreKeyTextOutputFormat"
    ser_de_info {
      serialization_library = "org.apache.hadoop.hive.serde2.lazy.LazySimpleSerDe"
      parameters = {
        "field.delim"          = " "
        "serialization.format" = " "
      }
    }
    dynamic "columns" {
      for_each = local.flow_columns
      content {
        name = columns.value[0]
        type = columns.value[1]
      }
    }
  }
}

resource "aws_glue_catalog_table" "cloudtrail" {
  name          = "cloudtrail_logs"
  database_name = aws_glue_catalog_database.logs.name
  table_type    = "EXTERNAL_TABLE"
  parameters = merge(local.projection, {
    "EXTERNAL"                  = "TRUE"
    "storage.location.template" = "${local.trail_location}$${day}"
  })

  partition_keys {
    name = "day"
    type = "string"
  }

  storage_descriptor {
    location      = local.trail_location
    input_format  = "com.amazon.emr.cloudtrail.CloudTrailInputFormat"
    output_format = "org.apache.hadoop.hive.ql.io.HiveIgnoreKeyTextOutputFormat"
    ser_de_info {
      serialization_library = "org.apache.hive.hcatalog.data.JsonSerDe"
    }
    dynamic "columns" {
      for_each = local.trail_columns
      content {
        name = columns.value[0]
        type = columns.value[1]
      }
    }
  }
}

# Saved queries (athena-queries/*.sql). The first line of each file, a "-- " comment, is its description.
resource "aws_athena_named_query" "saved" {
  for_each    = fileset(var.queries_dir, "*.sql")
  name        = trimsuffix(each.value, ".sql")
  description = trimprefix(split("\n", file("${var.queries_dir}/${each.value}"))[0], "-- ")
  workgroup   = "primary"
  database    = aws_glue_catalog_database.logs.name
  query       = file("${var.queries_dir}/${each.value}")
}
