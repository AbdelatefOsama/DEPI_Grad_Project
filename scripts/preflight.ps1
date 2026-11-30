<#
  NileTech - what does this AWS account allow? (read-only checks + 2 throw-away test resources)
  Creates and immediately deletes: an IAM role "niletech-preflight-test" and a log group in us-east-1.
  Nothing else is changed. Results are also written to preflight-result.txt next to this script.
#>
param([string]$Region = "eu-north-1", [string]$AwsProfile = "")

$Here = Split-Path -Parent $MyInvocation.MyCommand.Path
$Out = Join-Path $Here "preflight-result.txt"
$AwsExe = @(Get-Command aws -CommandType Application -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Source)[0]
if (-not $AwsExe) { Write-Host "AWS CLI not found." -ForegroundColor Red; exit 1 }
$results = New-Object System.Collections.Generic.List[string]

function Run([string[]]$a, [string]$reg, [string]$format = "json") {
    $all = @($a) + @("--region", $reg, "--output", $format)
    if ($AwsProfile) { $all += @("--profile", $AwsProfile) }
    $prev = $ErrorActionPreference; $ErrorActionPreference = "Continue"
    $text = (& $AwsExe @all 2>&1 | ForEach-Object { $_.ToString() } | Where-Object { $_ -ne "System.Management.Automation.RemoteException" }) -join " "
    $code = $LASTEXITCODE
    $ErrorActionPreference = $prev
    return @{ code = $code; text = $text }
}

function Check([string]$name, [string[]]$a, [string]$reg = $Region, [switch]$DryRun) {
    $r = Run $a $reg
    if ($DryRun) { $ok = $r.text -match "DryRunOperation" } else { $ok = $r.code -eq 0 }
    if ($ok) { $line = "[ OK ] $name"; $color = "Green" }
    elseif ($r.text -match "service control policy|explicit deny") { $line = "[DENY] $name  (blocked by an AWS account policy)"; $color = "Red" }
    else {
        $why = ($r.text -replace "\s+", " ").Trim()
        if ($why.Length -gt 160) { $why = $why.Substring(0, 160) + "..." }
        $line = "[FAIL] $name  ($why)"; $color = "Yellow"
    }
    Write-Host $line -ForegroundColor $color
    $results.Add($line)
    return $ok
}

$id = Run @("sts", "get-caller-identity", "--query", "Account") $Region "text"
$account = ($id.text -split "\s+")[0].Trim('"')
if ($id.code -ne 0 -or -not $account) { Write-Host "AWS CLI is not signed in: $($id.text)" -ForegroundColor Red; exit 1 }
$head = "NileTech preflight  account=$account  region=$Region  $(Get-Date -Format s)"
Write-Host $head -ForegroundColor Cyan
$results.Add($head)

Write-Host "`n-- Core (should all be OK)" -ForegroundColor Cyan
Check "EC2 / VPC: create VPC (dry run)" @("ec2", "create-vpc", "--cidr-block", "10.250.0.0/16", "--dry-run") -DryRun | Out-Null
Check "EC2: Elastic IP (dry run)" @("ec2", "allocate-address", "--domain", "vpc", "--dry-run") -DryRun | Out-Null
Check "Elastic Load Balancing" @("elbv2", "describe-load-balancers") | Out-Null
Check "RDS" @("rds", "describe-db-instances") | Out-Null
Check "S3" @("s3api", "list-buckets") | Out-Null
Check "KMS" @("kms", "list-keys") | Out-Null
Check "Lambda" @("lambda", "list-functions") | Out-Null
Check "EventBridge" @("events", "list-rules") | Out-Null
Check "SNS" @("sns", "list-topics") | Out-Null
Check "SQS" @("sqs", "list-queues") | Out-Null
Check "CloudWatch" @("cloudwatch", "describe-alarms", "--max-records", "1") | Out-Null
Check "CloudWatch Logs" @("logs", "describe-log-groups", "--limit", "1") | Out-Null
Check "CloudTrail" @("cloudtrail", "describe-trails", "--include-shadow-trails") | Out-Null
Check "AWS Config" @("configservice", "describe-configuration-recorders") | Out-Null
Check "Athena" @("athena", "list-work-groups") | Out-Null
Check "Glue" @("glue", "get-databases") | Out-Null
Check "Systems Manager" @("ssm", "describe-instance-information") | Out-Null
Check "Secrets Manager" @("secretsmanager", "list-secrets") | Out-Null
Check "Route 53 Resolver query logs" @("route53resolver", "list-resolver-query-log-configs") | Out-Null
Check "CloudFront" @("cloudfront", "list-distributions") "us-east-1" | Out-Null
Check "WAF for CloudFront" @("wafv2", "list-web-acls", "--scope", "CLOUDFRONT") "us-east-1" | Out-Null
Check "ACM in us-east-1" @("acm", "list-certificates") "us-east-1" | Out-Null
Check "Budgets" @("budgets", "describe-budgets", "--account-id", $account) "us-east-1" | Out-Null
Check "EBS encryption by default" @("ec2", "get-ebs-encryption-by-default") | Out-Null
Check "S3 account Block Public Access" @("s3control", "get-public-access-block", "--account-id", $account) | Out-Null

Write-Host "`n-- Services the design uses that may be blocked on this plan" -ForegroundColor Cyan
Check "GuardDuty" @("guardduty", "list-detectors") | Out-Null
Check "Transit Gateway (dry run)" @("ec2", "create-transit-gateway", "--dry-run") -DryRun | Out-Null
Check "Site-to-Site VPN customer gateway (dry run)" @("ec2", "create-customer-gateway", "--type", "ipsec.1", "--public-ip", "1.2.3.4", "--bgp-asn", "65000", "--dry-run") -DryRun | Out-Null
Check "Site-to-Site VPN gateway (dry run)" @("ec2", "create-vpn-gateway", "--type", "ipsec.1", "--dry-run") -DryRun | Out-Null
Check "Client VPN" @("ec2", "describe-client-vpn-endpoints") | Out-Null

Write-Host "`n-- Write tests (created and deleted at once)" -ForegroundColor Cyan
$trust = Join-Path ([IO.Path]::GetTempPath()) "niletech-preflight-trust.json"
[IO.File]::WriteAllText($trust, '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"ec2.amazonaws.com"},"Action":"sts:AssumeRole"}]}', (New-Object System.Text.UTF8Encoding($false)))
$inline = Join-Path ([IO.Path]::GetTempPath()) "niletech-preflight-policy.json"
[IO.File]::WriteAllText($inline, '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"ec2:DescribeInstances","Resource":"*"}]}', (New-Object System.Text.UTF8Encoding($false)))
if (Check "IAM: create a role" @("iam", "create-role", "--role-name", "niletech-preflight-test", "--assume-role-policy-document", "file://$trust")) {
    Check "IAM: put an inline policy" @("iam", "put-role-policy", "--role-name", "niletech-preflight-test", "--policy-name", "test", "--policy-document", "file://$inline") | Out-Null
    Check "IAM: attach AmazonSSMManagedInstanceCore" @("iam", "attach-role-policy", "--role-name", "niletech-preflight-test", "--policy-arn", "arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore") | Out-Null
    Run @("iam", "detach-role-policy", "--role-name", "niletech-preflight-test", "--policy-arn", "arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore") $Region | Out-Null
    Run @("iam", "delete-role-policy", "--role-name", "niletech-preflight-test", "--policy-name", "test") $Region | Out-Null
    Run @("iam", "delete-role", "--role-name", "niletech-preflight-test") $Region | Out-Null
}
if (Check "CloudWatch Logs in us-east-1 (for WAF logs)" @("logs", "create-log-group", "--log-group-name", "aws-waf-logs-niletech-preflight") "us-east-1") {
    Run @("logs", "delete-log-group", "--log-group-name", "aws-waf-logs-niletech-preflight") "us-east-1" | Out-Null
}

[IO.File]::WriteAllLines($Out, $results)
Write-Host "`nSaved to $Out" -ForegroundColor Cyan
