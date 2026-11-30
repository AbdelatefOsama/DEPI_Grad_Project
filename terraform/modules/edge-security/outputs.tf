output "cloudfront_distribution_id" {
  value = aws_cloudfront_distribution.this.id
}

output "cloudfront_domain_name" {
  value = aws_cloudfront_distribution.this.domain_name
}

output "website_url" {
  value = local.use_domain ? "https://${local.site_name}/" : "https://${aws_cloudfront_distribution.this.domain_name}/"
}

output "static_bucket_name" {
  value = aws_s3_bucket.static.id
}

output "waf_web_acl_name" {
  value = aws_wafv2_web_acl.this.name
}

output "waf_web_acl_id" {
  value = aws_wafv2_web_acl.this.id
}

output "waf_web_acl_arn" {
  value = aws_wafv2_web_acl.this.arn
}

output "route53_health_check_id" {
  value = local.use_domain ? aws_route53_health_check.site[0].id : ""
}
