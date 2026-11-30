# Validation tests (run after `terraform apply`)

Each test names the instance to open with Session Manager
(`aws ssm start-session --region eu-north-1 --target <instance-id>`) and the command to type.
Instance IDs and addresses: `terraform output test_targets`. Record the output as evidence in `evidence/`.

## Network and connectivity (O1, O2)

| # | From | Command | Expected | Req. |
|---|---|---|---|---|
| N1 | your laptop | `curl -s -o /dev/null -w "%{http_code}\n" http://<alb_dns_name>/app/` | `403` (only CloudFront may use the ALB) | O1, O3 |
| N2 | your laptop | open `<website_url>` and `<website_url>app/` | static page, then the app page with the instance ID | FR-03, FR-13 |
| N3 | your laptop | `curl -s -o /dev/null -w "%{http_code}\n" https://niletech-static-<account>.s3.eu-north-1.amazonaws.com/index.html` | `403` (bucket only readable by CloudFront) | O3 |
| N4 | any app instance | `curl -s http://<shared_internal_api>` | JSON from the internal API (workload → TGW → shared; on a free-plan account: → VPC peering) | FR-10 |
| N5 | any app instance | `curl -s http://<legacy_onprem_server>/` and `ping -c3 <legacy_onprem_server>` | legacy page and replies (workload → TGW → VPN → strongSwan; free plan: → strongSwan ↔ strongSwan IPsec) | FR-11 |
| N6 | `onprem-legacy-server` | `curl -m 5 http://<shared_api_ip>:8080/` | **times out**: the on-prem route table has no route to shared services (segmentation) | FR-10 |
| N7 | `onprem-strongswan-cgw` | `sudo ipsec statusall` | 2 × `ESTABLISHED`, 2 × `INSTALLED` child SAs (free plan: 1 × each, `niletech-site-to-site`) | FR-11, NFR-06 |
| N8 | `partner-client` | `curl -s http://<privatelink_endpoint>/` | JSON from the internal API through PrivateLink | FR-09 |
| N9 | `partner-client` | `ping -c3 <shared_api_ip>` | replies over the peering connection | FR-07 |
| N10 | `partner-client` | `curl -m 5 http://10.10.10.10/` | **times out**: the partner cannot reach the workload VPC | FR-09 |
| N11 | console | EC2 → Instances | no instance in the workload VPC has a public IP; no SG allows 22/3389 | NFR-01, NFR-02 |
| N12 | Client VPN (if enabled) | connect with `niletech.ovpn`, then `curl http://<app instance IP>/app/` | page; connection listed in `/niletech/client-vpn` logs | FR-12 |

## Edge (O3)

| # | Command (from your laptop) | Expected |
|---|---|---|
| E1 | `curl -s -o /dev/null -w "%{http_code}\n" "<website_url>?id=1%20OR%201=1"` | `403` (SQLi rule) |
| E2 | `curl -s -o /dev/null -w "%{http_code}\n" "<website_url>?q=<script>alert(1)</script>"` | `403` (cross-site scripting, common rule set) |
| E3 | `for i in $(seq 1 1500); do curl -s -o /dev/null -w "%{http_code}\n" <website_url>; done \| sort \| uniq -c` | `403` appears after ~1000 requests in 5 minutes (rate rule) |
| E4 | CloudWatch → Log groups (us-east-1) → `aws-waf-logs-niletech` | blocked requests with the matching rule |

## Logging (O4)

| # | Where | Expected |
|---|---|---|
| L1 | S3 → `niletech-central-logs-<account>` → `AWSLogs/<account>/` | `CloudTrail/` and `vpcflowlogs/` folders, objects encrypted with the KMS key |
| L2 | Athena → saved queries → `rejected-flows-last-24h` | rows (try N6/N10 first) |
| L3 | Athena → `security-group-changes-last-7d` | the security group changes made by Terraform |
| L4 | `aws s3 rm s3://niletech-central-logs-<account>/AWSLogs/<account>/... ` as a non-admin role | `AccessDenied` (deny-delete policy) |
| L5 | `aws cloudtrail validate-logs --trail-arn <trail arn> --start-time <ISO time>` | digest and log files valid |

## Detection and response (O5, O6)

| # | How | Expected |
|---|---|---|
| D1 | Platform → Response lab → Sample findings | e-mail "Sample finding (no action)"; drill incident in the platform |
| D2 | Platform → Response lab → Unauthorized API call | `CIS-UnauthorizedAPICalls` alarm and e-mail within ~5 minutes |
| D3 | Platform → Response lab → C2 DNS lookup on `niletech-drill-target` | within ~15 min with GuardDuty (about 1 min with the threat detector): a finding, the drill instance has only `quarantine-sg`, tags `Compromised=true`, a snapshot tagged `IR-Finding`, an e-mail listing the actions; timeline in the platform |
| D4 | Platform → Incidents → the D3 incident → Rollback | original security groups back, isolation tags removed |
| D5 | Remove `quarantine-sg` from a VPC by hand (lab only), repeat D3 | `IsolateInstanceErrors` alarm, message in `isolate-instance-dlq` |
| D6 | Console sign-in without MFA as an IAM user | `CIS-ConsoleLoginWithoutMFA` alarm |

## Monitoring (O7)

| # | Where | Expected |
|---|---|---|
| M1 | `terraform output -raw dashboard_url` | widgets for CloudFront, WAF, rejected flows, ALB, targets, app CPU, NAT, playbook, RDS, VPN, Transit Gateway and the alarm list |

## Platform

| # | How | Expected |
|---|---|---|
| P1 | Platform → Compliance | CIS checks pass for everything this project controls (root MFA and IAM-user MFA depend on your account) |
| P2 | Platform → Network | the four VPCs, the Transit Gateway and both VPN tunnels `UP` |
| P3 | Platform → Edge | WAF rules and blocked requests from E1-E3 |

## Threat detector (free-plan accounts, `findings_source = "detector"`)

| # | From | Command | Expected |
|---|---|---|---|
| T1 | `niletech-drill-target` | `curl -m 3 http://45.76.12.34:3333/` (the drill security group blocks it: nothing leaves the VPC, but the attempt is in the flow logs) | `CryptoCurrency:EC2/BitcoinTool.B` (severity 8) → instance isolated within ~2 minutes |
| T2 | `niletech-drill-target` (before T1, or after re-creating it) | `for p in $(seq 1 40); do timeout 1 bash -c "echo > /dev/tcp/10.10.20.10/$p" 2>/dev/null; done` | `Recon:EC2/Portscan` (severity 5): finding only, no isolation |
| T3 | any app instance | `aws ec2 terminate-instances --region eu-north-1 --instance-ids i-0123456789abcdef0` | refused; `UnauthorizedAccess:EC2/InstanceCredentialMisuse` (severity 8) → the instance is detached from the Auto Scaling group and isolated |
| T4 | CloudWatch → Log groups → `/aws/lambda/threat-detector` | one JSON line per finding (`"step": "finding"`) |
