# NileTech infrastructure (Terraform)

Everything in the System Design (Part 1, section 4) is built from this folder, in the `eu-north-1` region
of account `048364544950`, and connected to the NileTech security platform.

```
terraform/
├── environments/
│   ├── account/   apply once and keep: S3 Block Public Access, EBS encryption by default,
│   │              IAM password policy, AWS Budgets alert (FR-23)
│   └── lab/       the whole architecture; create it for a lab session, destroy it afterwards
└── modules/
    ├── centralized-logging/   KMS key, central log bucket, CloudTrail, CloudWatch Logs, Glue/Athena, saved queries
    ├── vpc-core/              workload VPC (3 tiers × 2 AZs), NAT, NACLs, SGs, endpoints, ALB, app ASG, RDS, drill instance
    ├── hybrid-connectivity/   shared / partner / on-prem VPCs, Transit Gateway, Site-to-Site VPN + strongSwan,
    │                          PrivateLink, VPC peering, Client VPN
    ├── edge-security/         CloudFront, private S3 origin (OAC), WAF + logs, optional Route 53 + health check
    ├── detection-response/    GuardDuty, SNS, CIS metric filters + alarms, EventBridge, Lambda playbook, DLQ, quarantine SGs
    ├── monitoring-dashboard/  CloudWatch dashboard (FR-34)
    ├── security-platform/     NileTech security platform instance, wired to everything above
    └── account-baseline/      used by environments/account
```

## What gets created

| Area | Resources | Requirement |
|---|---|---|
| Workload VPC `10.10.0.0/16` | public / app / data subnets in 2 AZs, IGW, NAT gateway, route tables, NACL per tier, `alb-sg`, `app-sg`, `db-sg`, `platform-sg`, S3 gateway endpoint + policy, SSM interface endpoints, flow logs (S3 + CloudWatch) | FR-01..06, FR-08, FR-17 |
| Application | internet-facing ALB (only CloudFront can use it: prefix list + secret header), Auto Scaling group of 2 private instances, access logs | FR-03, FR-26 |
| Database | RDS MySQL 8.0, private, encrypted, TLS required, password managed in Secrets Manager | FR-04 |
| Hub | Transit Gateway with 3 route tables: workload ↔ shared, workload ↔ on-prem, on-prem ↛ shared | FR-10 |
| Data centre | `172.16.0.0/16` VPC, strongSwan router (Ubuntu) with 2 IPsec tunnels (IKEv2, AES-256), legacy server | FR-11 |
| Partner | `10.30.0.0/16` VPC, interface endpoint → PrivateLink → NLB → internal API in shared services `10.20.0.0/16`; peering lab | FR-07, FR-09 |
| Remote users | Client VPN `10.100.0.0/22`, certificate authentication, connection logs (off by default: most expensive item) | FR-12 |
| Edge | CloudFront (HTTPS), private S3 origin with OAC, `/app/*` → ALB, WAF (IP reputation, common, known bad inputs, SQLi, rate limit), WAF logs | FR-13, FR-14, FR-26 |
| Logging | KMS key, central bucket (SSE-KMS, versioning, Block Public Access, deny-delete policy, 90-day lifecycle), multi-region CloudTrail with log file validation, Glue tables + 7 saved Athena queries | FR-18, FR-24, FR-25, FR-27 |
| Detection | GuardDuty, 13 CIS metric filters + alarms, VPN tunnel alarm | FR-28, FR-29 |
| Response | EventBridge rule `guardduty-high-ec2` (severity ≥ 7) → Lambda `isolate-instance` (quarantine, detach from ASG, deregister, snapshot, tag, e-mail), retries, DLQ, error alarms, `quarantine-sg` in every VPC | FR-30..33 |
| Monitoring | CloudWatch dashboard `niletech-security-operations` | FR-34 |
| Platform | private `t3.small`, no inbound rules, IMDSv2, encrypted disk, `IR-Exclude=true`, configuration generated from these resources, data in RDS | — |

## Cost

Hourly services run only while the lab exists. Rough on-demand prices (check the
[AWS Pricing Calculator](https://calculator.aws/) for your region and date):

| Item (default settings) | ≈ USD per hour |
|---|---|
| Transit Gateway: 3 attachments (2 VPCs + VPN) | 0.15 |
| Site-to-Site VPN connection | 0.05 |
| NAT gateway (one) | 0.05 |
| ALB + NLB | 0.05 |
| Interface endpoints (4) | 0.04 |
| Public IPv4 addresses (≈5) | 0.03 |
| EC2: 7 × t3.micro + 1 × t3.small | 0.10 |
| RDS db.t3.micro single-AZ | 0.02 |
| **Total** | **≈ 0.50 per hour ≈ 4 USD for an 8-hour session ≈ 12 USD per day** |

Plus small monthly items (WAF ≈ 10 USD/month while it exists, KMS 1 USD, alarms, logs). Client VPN adds
≈ 0.10 USD/hour + 0.05 per connected user. **Run `terraform destroy` at the end of every session**
(NFR-12, constraint "hourly services only during lab sessions"). Every billed component has a switch in
`terraform.tfvars`.

## Accounts on the AWS free plan (new sign-up experience)

Accounts created with "Sign up for AWS (new)" are organised in *projects* and an AWS-managed
service control policy blocks **GuardDuty**, **Transit Gateway** and **Site-to-Site VPN**, and every
Region except the project's. Check an account with `preflight.cmd` (prints `[DENY]` for blocked
services). For those accounts use `free-plan.tfvars.example`; the design is kept with these substitutes:

| Design (blocked) | On a free-plan project |
|---|---|
| GuardDuty | **NileTech threat detector** (`lambda/threat-detector`): Route 53 Resolver query logs (C2 / mining domains, DNS tunnelling), VPC Flow Logs (reverse-shell / IRC / mining ports, outbound port scans) and CloudTrail (refused calls made with an instance's credentials). Findings in GuardDuty format → DynamoDB `niletech-findings` (read by the platform, `NT_FINDINGS_SOURCE=detector`) and EventBridge → the same `guardduty-high-ec2` rule → `isolate-instance`. Detection takes seconds instead of GuardDuty's ~15 minutes. |
| Transit Gateway hub | VPC peering workload ↔ shared services. Peering is not transitive, so the data centre still cannot reach shared services (same segmentation). |
| Site-to-Site VPN | IPsec between two strongSwan routers (workload public subnet ↔ data centre), IKEv2 / AES-256 / SHA-256 / DH 14, key in Parameter Store. One tunnel instead of two. |
| Multi-region CloudTrail | Single-region trail (CIS 3.1 shows as failed on the platform's compliance page, by design of the account). |

New accounts also have limits that AWS lifts on request (found on a real free-plan account):

| Limit | Error | Fix |
|---|---|---|
| 8 vCPUs in total | `VcpuLimitExceeded` | Service Quotas → Amazon EC2 → *Running On-Demand Standard (A, C, D, H, I, M, R, T, Z) instances* → request 32 |
| CloudFront | `Your account must be verified before you can add new CloudFront resources` | AWS Support case (account verification) |
| Load balancers | `This AWS account currently does not support creating load balancers` | same Support case |
| RDS backups | `FreeTierRestrictionError` | `rds_backup_retention_days = 1`, `rds_max_allocated_storage = 0` |
| Auto Scaling | cannot assume `AWSServiceRoleForAutoScaling` | the app tier uses fixed instances (`app_instance_count`) |

`free-plan.tfvars.example` turns off what needs AWS's approval (`enable_alb`, `enable_edge`,
`enable_privatelink`, test instances) so the rest deploys now; switch them back on and apply again
once AWS has answered.

AWS Config (14 managed rules) is added in both cases. With the free-plan settings the lab costs about
**0.30 USD per hour** (no Transit Gateway / VPN charges; one more `t3.micro` router).

## Before the first apply

1. Install [Terraform](https://developer.hashicorp.com/terraform/install) ≥ 1.6 (Windows: `winget install Hashicorp.Terraform`),
   the [AWS CLI v2](https://awscli.amazonaws.com/AWSCLIV2.msi) and the
   [Session Manager plugin](https://s3.amazonaws.com/session-manager-downloads/plugin/latest/windows/SessionManagerPluginSetup.exe).
2. Sign in with an **administrator** identity of account `048364544950` (IAM Identity Center:
   `aws configure sso`, or an IAM user's access key with `aws configure`; never the root user). Region `eu-north-1`.
   Check: `aws sts get-caller-identity`.
3. Put the platform release in `release/`:
   `release/niletech-security-platform-1.3.0.zip`.

## Deploy

```bash
# 1. Account baseline (once)
cd terraform/environments/account
cp terraform.tfvars.example terraform.tfvars      # Windows: copy terraform.tfvars.example terraform.tfvars
# edit budget_emails
terraform init
terraform apply

# 2. The lab
cd ../lab
cp terraform.tfvars.example terraform.tfvars       # free-plan project: cp free-plan.tfvars.example terraform.tfvars
# edit alert_emails, choose the switches
terraform init
terraform plan -out lab.plan                       # read it
terraform apply lab.plan                           # 15-25 minutes (VPN, RDS and CloudFront are the slow ones)
```

Then:

1. **Confirm the SNS e-mails** ("AWS Notification - Subscription Confirmation") or no alert will arrive.
2. Wait ~5 minutes for the instances to finish installing.
3. Open the platform: run the command from `terraform output -raw platform_open_command`, keep it open,
   browse to <http://localhost:8080>.
4. First visit: `terraform output -raw platform_setup_token_command` → in that session
   `sudo cat /var/lib/niletech/setup-token`. Create the admin account, scan the QR code, add the team.

### NileTech Store (the application tier)

`apps/store` is the customer-facing store the app servers run behind CloudFront + WAF and the ALB:
register, sign in, a catalogue of security products, cart, checkout (no real payment) and order history.
Its data is in the `niletech_store` database on the project's RDS instance.

- **No database password anywhere.** The app servers have their own role that may only
  `rds-db:connect` as `store_app` (IAM database authentication, TLS required) and read the session key from
  SSM (`/niletech/store/session-key`). The platform creates the database and that user at its first boot
  (`niletech provision-app-db niletech_store store_app`); until then the store answers "starting up".
- Passwords: scrypt with a per-user salt, a password policy, a 15-minute lock after 5 wrong passwords, the
  same answer for unknown e-mails, CSRF tokens on every form, HttpOnly/Secure/SameSite cookies, a strict CSP,
  parameterised SQL and orders scoped to their owner (13 tests in `apps/store/tests`, run against MySQL).
- Security events (sign-ins, failures, lockouts, orders) are JSON lines in the journal of each app server:
  `sudo journalctl -u niletech-store`.
- The app source travels in the (gzip) user data; a change replaces the app servers. Turn it off with
  `enable_store = false` (the old static page comes back).

### After upgrading to a paid plan

`environments/lab/full.tfvars.example` turns the whole design back on: GuardDuty, a multi-region trail,
the Transit Gateway with AWS Site-to-Site VPN, PrivateLink, Client VPN, the ALB, CloudFront + WAF,
7-day RDS backups and two app servers. `niletech-update.cmd` writes it by default (`-Profile free` keeps
the free-plan limits). Two account limits stay until AWS raises them:

| Limit | Symptom | Fix |
|---|---|---|
| EC2 vCPUs (8 on new accounts) | `VcpuLimitExceeded` | Service Quotas: L-1216C47A to 16, then `enable_test_instances` / `enable_drill_instance = true` |
| Load balancing on new accounts | `does not support creating load balancers` | Support case (Account and billing) |

### Platform accounts kept in Terraform

Put the team in `environments/lab/users.auto.tfvars` (copy `users.auto.tfvars.example`; Terraform reads it by
itself and the file is git-ignored). Terraform stores the list in the SSM parameter `/niletech/platform/users`,
and the platform (1.2.0+) creates each account with its role at start-up and every 5 minutes:

```hcl
platform_users = [
  { email = "mazen@example.com", name = "Mazen Reda", role = "admin" },
  { email = "sara@example.com",  name = "Sara Adel",  role = "analyst" },
]
```

- Change a role or add someone: edit the file, `terraform apply`. Within 5 minutes the platform follows.
- A listed account's role can't be changed on the Users page (it shows a **Terraform** badge).
- Removing a line never deletes an account; disable it on the Users page. The last active admin is never demoted.
- New accounts' temporary passwords: `terraform output -raw platform_users_command`, then `sudo niletech sync-users`.
- After `terraform destroy` and a new apply, the same accounts and roles come back; passwords and
  authenticators are new, because they live in the database.

Useful outputs: `terraform output` (website URL, dashboard URL, VPN tunnel addresses, test targets).
Client VPN profile (when enabled): `terraform output -raw client_vpn_config > niletech.ovpn`.

## Tear down

```bash
cd terraform/environments/lab
terraform destroy
```

Before destroying, check for instances the playbook detached from the Auto Scaling group
(they are kept as evidence and are not in the Terraform state, so they would block the VPC deletion):

```bash
aws ec2 describe-instances --region eu-north-1 --filters Name=tag:Compromised,Values=true \
  --query "Reservations[].Instances[].[InstanceId,Tags[?Key=='Name']|[0].Value]" --output table
```

Terminate them once the investigation is finished, and delete their forensic snapshots
(`tag:IR-Finding`) when you no longer need them. The KMS key is deleted after a 7-day waiting period.
`environments/account` is **not** destroyed.

## Notes and limits

- **Custom domain (optional)**: set `domain_name` and `hosted_zone_id` (a public hosted zone in this account).
  You get `https://www.<domain>` with an ACM certificate, HTTPS between CloudFront and the ALB
  (`origin.<domain>`), Route 53 records and a health check (FR-15). Without a domain, the site uses the
  `*.cloudfront.net` name over HTTPS and CloudFront reaches the ALB over HTTP; the ALB still only answers
  CloudFront (prefix list + secret header).
- **State**: local by default. The state contains secrets (VPN pre-shared keys, the origin header,
  Client VPN keys): never commit it (already in `.gitignore`). For shared use, move it to an S3 backend
  with encryption, versioning and a lock.
- **VPN tunnels** come up 2-5 minutes after the router boots. On the router: `sudo ipsec statusall`.
- **The drill instance** (`IR-Drill=true`) is meant to be isolated by the playbook during the
  "C2 DNS lookup" drill. Re-create it with
  `terraform apply -replace="module.vpc_core.aws_instance.drill[0]"`.
- **Shield Advanced, Firewall Manager, Global Accelerator** are documented only (design constraint).
- **Quotas**: the lab adds 4 VPCs; the default limit is 5 per region (the default VPC is the fifth) and
  5 Elastic IPs. Delete unused VPCs or request an increase if `apply` reports a limit.
- Checked offline (`terraform fmt`, every argument and reference against the AWS provider 5.99 schema,
  rendered user-data scripts, Lambda unit tests against an emulator). It has **not yet been applied to a
  real AWS account**: read `terraform plan` before the first apply and keep the first session supervised.
