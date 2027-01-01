# Validation results, 7 December 2026

All 17 automated checks passed in account 416113246960, region eu-north-1 (run started 13:22 UTC), and the edge tests
E1 and E2 passed by hand once AWS re-enabled CloudFront the same afternoon. Raw output and screenshots are in
[evidence/2026-12-07-validation](../../evidence/2026-12-07-validation).

| Test | What it proves | Result | Evidence |
| --- | --- | --- | --- |
| N1 | The ALB cannot be reached directly from the internet | Pass | Direct request dropped (HTTP 000): `alb-sg` admits only the CloudFront origin-facing prefix list |
| N2 | Site and store served through CloudFront and WAF | Pass | `N2-store-via-cloudfront.png` |
| N3 | The S3 origin is private | Pass | Direct S3 URL returns AccessDenied (`N3-s3-direct-access-denied.png`) |
| N4 | Workload reaches shared services over VPC peering | Pass | `niletech-app-1` → 10.20.1.11:8080, HTTP 200 |
| N5 | Workload reaches the on-prem legacy server over IPsec | Pass | HTTP 200 from 172.16.1.63, ping 3/3 |
| N6 | On-prem cannot reach shared services | Pass | Request timed out (curl code 28) |
| N7 | The site-to-site IPsec tunnel is up | Pass | `niletech-site-to-site` ESTABLISHED, child SA INSTALLED |
| N8 | Partner reaches the internal API through PrivateLink | Pass | HTTP 200 through the interface endpoint |
| N9 | Partner reaches the shared VPC over peering | Pass | Ping 3/3; port 8080 closed, so the API is offered only through PrivateLink |
| N10 | Partner cannot reach the workload VPC | Pass | Request to 10.10.10.27 timed out |
| N11 | No public IP on workload servers, no admin port open | Pass | Only public IP is the strongSwan VPN gateway (needed for IPsec, SG admits IPsec from one /32) |
| L1 | CloudTrail and flow logs reach the central bucket, encrypted | Pass | SSE-KMS objects under `CloudTrail/` and `vpcflowlogs/` |
| L2 | Rejected flows can be queried with Athena | Pass | `rejected-flows-last-24h`: 100 rows |
| L3 | Security group changes can be queried with Athena | Pass | Includes the isolation at 13:26:49 UTC |
| L4 | Logs cannot be deleted or altered | Pass | Bucket policy statement `DenyLogTamperingExceptAdmins` |
| L5 | CloudTrail log files are intact | Pass | 6/6 digest files, 88/88 log files valid |
| E1 | SQL injection blocked by AWS WAF | Pass | `E1-sqli-blocked.png`; the same page without the attack loads normally |
| E2 | Cross-site scripting blocked by AWS WAF | Pass | `E2-xss-blocked.png` |
| T2 | Port scan detected without isolation | Pass | `Recon:EC2/Portscan` (severity 5) after about 30 s |
| T1 / D3 | Mining-pool connection detected and host isolated automatically | Pass | Finding after about 45 s, isolated in 59 s end to end; MTTD 0 s, MTTC 46 s on the dashboard; containment e-mail |
| T4 | The threat detector logs every finding | Pass | 2 `"step": "finding"` lines |
| M1 | CloudWatch alarms in place | Pass | 16 alarms, 15 OK, 1 in ALARM (`CIS-UnauthorizedAPICalls`, refused CloudFront and SCP-denied calls) |

Not run on 7 December: E3, E4, D1, D2, D4, D6, P1–P3, T3. N12 does not apply: Client VPN is denied by the account's
service control policy and replaced by SSM port forwarding. D5 passed on 23 November 2026.
