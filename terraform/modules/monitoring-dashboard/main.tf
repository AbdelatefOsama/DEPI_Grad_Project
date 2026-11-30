# One CloudWatch dashboard for every tier and the security plane (FR-34, O7, UC-11).
# Each widget is encoded on its own so optional widgets (edge, ALB, RDS, VPN, TGW, detector) can be left out.

terraform {
  required_providers {
    aws = { source = "hashicorp/aws" }
  }
}

locals {
  r     = var.region
  graph = { view = "timeSeries", stacked = false, period = 300 }

  header = jsonencode({
    type       = "text", width = 24, height = 2
    properties = { markdown = "# NileTech infrastructure and security\nEdge → ALB → app → RDS, NAT, VPN, and the detection and response plane. Alarms notify the **security-alerts** topic." }
  })

  alarms = jsonencode({
    type       = "alarm", width = 24, height = 5
    properties = { title = "Security and health alarms", alarms = var.alarm_arns, sortBy = "stateUpdatedTimestamp" }
  })

  cloudfront = jsonencode({
    type = "metric", width = 8, height = 6
    properties = merge(local.graph, {
      title = "CloudFront requests and error rates", region = "us-east-1", stat = "Sum"
      metrics = [
        ["AWS/CloudFront", "Requests", "DistributionId", var.cloudfront_distribution_id, "Region", "Global"],
        ["AWS/CloudFront", "4xxErrorRate", "DistributionId", var.cloudfront_distribution_id, "Region", "Global", { stat = "Average", yAxis = "right" }],
        ["AWS/CloudFront", "5xxErrorRate", "DistributionId", var.cloudfront_distribution_id, "Region", "Global", { stat = "Average", yAxis = "right" }],
      ]
    })
  })

  waf = jsonencode({
    type = "metric", width = 8, height = 6
    properties = merge(local.graph, {
      title = "WAF allowed vs blocked", region = "us-east-1", stat = "Sum"
      metrics = [
        ["AWS/WAFV2", "AllowedRequests", "WebACL", var.waf_web_acl_name, "Rule", "ALL"],
        ["AWS/WAFV2", "BlockedRequests", "WebACL", var.waf_web_acl_name, "Rule", "ALL"],
      ]
    })
  })

  rejected = jsonencode({
    type = "metric", width = 8, height = 6
    properties = merge(local.graph, {
      title   = "Rejected network flows (workload VPC)", region = local.r, stat = "Sum"
      metrics = [["NileTech/Network", "RejectedFlows"]]
    })
  })

  alb = jsonencode({
    type = "metric", width = 8, height = 6
    properties = merge(local.graph, {
      title = "ALB requests and errors", region = local.r, stat = "Sum"
      metrics = [
        ["AWS/ApplicationELB", "RequestCount", "LoadBalancer", var.alb_arn_suffix],
        ["AWS/ApplicationELB", "HTTPCode_Target_5XX_Count", "LoadBalancer", var.alb_arn_suffix],
        ["AWS/ApplicationELB", "HTTPCode_ELB_4XX_Count", "LoadBalancer", var.alb_arn_suffix],
      ]
    })
  })

  targets = jsonencode({
    type = "metric", width = 8, height = 6
    properties = merge(local.graph, {
      title = "App targets: healthy / unhealthy", region = local.r, stat = "Minimum"
      metrics = [
        ["AWS/ApplicationELB", "HealthyHostCount", "TargetGroup", var.target_group_arn_suffix, "LoadBalancer", var.alb_arn_suffix],
        ["AWS/ApplicationELB", "UnHealthyHostCount", "TargetGroup", var.target_group_arn_suffix, "LoadBalancer", var.alb_arn_suffix, { stat = "Maximum" }],
      ]
    })
  })

  cpu = jsonencode({
    type = "metric", width = 8, height = 6
    properties = merge(local.graph, {
      title   = "App tier CPU", region = local.r, stat = "Average"
      metrics = [for id in var.app_instance_ids : ["AWS/EC2", "CPUUtilization", "InstanceId", id]]
    })
  })

  nat = jsonencode({
    type = "metric", width = 8, height = 6
    properties = merge(local.graph, {
      title = "NAT gateway", region = local.r, stat = "Sum"
      metrics = concat(
        [for id in var.nat_gateway_ids : ["AWS/NATGateway", "BytesOutToDestination", "NatGatewayId", id]],
        [for id in var.nat_gateway_ids : ["AWS/NATGateway", "ErrorPortAllocation", "NatGatewayId", id, { yAxis = "right" }]],
      )
    })
  })

  playbook = jsonencode({
    type = "metric", width = 8, height = 6
    properties = merge(local.graph, {
      title = "Playbook: invocations, errors, dead letters", region = local.r, stat = "Sum"
      metrics = [
        ["AWS/Lambda", "Invocations", "FunctionName", var.lambda_function_name],
        ["AWS/Lambda", "Errors", "FunctionName", var.lambda_function_name],
        ["AWS/SQS", "ApproximateNumberOfMessagesVisible", "QueueName", var.dlq_name, { stat = "Maximum", yAxis = "right" }],
      ]
    })
  })

  detector = jsonencode({
    type = "metric", width = 8, height = 6
    properties = merge(local.graph, {
      title = "Threat detector", region = local.r, stat = "Sum"
      metrics = [
        ["AWS/Lambda", "Invocations", "FunctionName", var.detector_function_name],
        ["AWS/Lambda", "Errors", "FunctionName", var.detector_function_name],
      ]
    })
  })

  rds = jsonencode({
    type = "metric", width = 8, height = 6
    properties = merge(local.graph, {
      title = "RDS MySQL", region = local.r, stat = "Average"
      metrics = [
        ["AWS/RDS", "CPUUtilization", "DBInstanceIdentifier", var.rds_identifier],
        ["AWS/RDS", "DatabaseConnections", "DBInstanceIdentifier", var.rds_identifier, { yAxis = "right" }],
      ]
    })
  })

  vpn = jsonencode({
    type = "metric", width = 8, height = 6
    properties = merge(local.graph, {
      title = "Site-to-Site VPN (1 = up)", region = local.r, stat = "Minimum"
      metrics = [
        ["AWS/VPN", "TunnelState", "VpnId", var.vpn_connection_id],
        ["AWS/VPN", "TunnelDataIn", "VpnId", var.vpn_connection_id, { stat = "Sum", yAxis = "right" }],
        ["AWS/VPN", "TunnelDataOut", "VpnId", var.vpn_connection_id, { stat = "Sum", yAxis = "right" }],
      ]
    })
  })

  tgw = jsonencode({
    type = "metric", width = 8, height = 6
    properties = merge(local.graph, {
      title = "Transit Gateway", region = local.r, stat = "Sum"
      metrics = [
        ["AWS/TransitGateway", "BytesIn", "TransitGateway", var.transit_gateway_id],
        ["AWS/TransitGateway", "BytesOut", "TransitGateway", var.transit_gateway_id],
        ["AWS/TransitGateway", "PacketDropCountNoRoute", "TransitGateway", var.transit_gateway_id, { yAxis = "right" }],
      ]
    })
  })

  widgets = concat(
    [local.header, local.alarms],
    var.cloudfront_distribution_id == "" ? [] : [local.cloudfront, local.waf],
    [local.rejected],
    var.alb_arn_suffix == "" ? [] : [local.alb, local.targets],
    [local.cpu, local.nat, local.playbook],
    var.detector_function_name == "" ? [] : [local.detector],
    var.rds_identifier == "" ? [] : [local.rds],
    var.vpn_connection_id == "" ? [] : [local.vpn],
    var.transit_gateway_id == "" ? [] : [local.tgw],
  )
}

resource "aws_cloudwatch_dashboard" "this" {
  dashboard_name = "${var.name_prefix}-security-operations"
  dashboard_body = "{\"widgets\":[${join(",", local.widgets)}]}"
}
