# Deployment guide

This guide installs the platform on one EC2 instance in a private app subnet of `workload-vpc`
(account `048364544950`, region `eu-north-1`). It takes about 30 minutes. Paid resources are
marked **(paid)**.

```
 Analyst laptop ──(SSM port forwarding or Client VPN)──► [internal ALB, HTTPS] ──► EC2 platform instance (app-a)
                                                                                  ├─ nginx :80  (front end, /api proxy)
                                                                                  └─ niletech-platform :8080 (API + GuardDuty sync)
                                                                                        │ IAM role, read-mostly
                                                                                        ▼
                         GuardDuty · EventBridge · Lambda · CloudWatch · SQS · SNS · EC2 · WAF · CloudFront · Athena
                                                                                        │
                                                         SQLite on the instance ──later──► RDS MySQL (data subnets)
```

## 1. What the platform reads

The platform shows what exists and says "isn't set up yet" for anything missing, so you can
install it before every part of the architecture is finished. It expects the names from the
project design (all can be changed in `/etc/niletech/platform.env`):

| AWS resource | Name in the design | Used by |
|---|---|---|
| GuardDuty detector | (found automatically) | Threats, incidents, drills |
| EventBridge rule | `guardduty-high-ec2` | Automated response, settings |
| Lambda function | `isolate-instance` | Automated response |
| SQS dead-letter queue | `isolate-instance-dlq` | Automated response |
| SNS topic | `security-alerts` | Settings (alert recipients) |
| CloudWatch alarms | the CIS metric-filter alarms and `IsolateInstanceErrors` | Alarms, dashboard, compliance |
| CloudTrail trail | any trail in the region | Compliance, health |
| WAF web ACL (CloudFront, us-east-1) | `niletech-waf` | Edge security |
| CloudFront distribution | (its ID) | Edge security |
| Athena database and tables | `niletech_logs`, `vpc_flow_logs`, `cloudtrail_logs` | Log investigation |

**The isolate-instance Lambda must tag what it does**, because that is how the platform follows
the playbook and how rollback works:

| Tag on the instance | Value |
|---|---|
| `Compromised` | `true` |
| `IR-Finding` | the GuardDuty finding ID |
| `IR-IsolatedAt` | ISO-8601 time of the isolation, e.g. `2026-11-12T10:42:05Z` |
| `IR-OriginalSGs` | the original security group IDs, comma-separated |

Forensic EBS snapshots must carry `IR-Finding=<finding id>`.

## 2. Network requirement: outbound HTTPS to AWS APIs

The service calls AWS APIs from a private subnet. Some of them (IAM, CloudFront, WAF for
CloudFront in us-east-1) have no VPC endpoint in `eu-north-1`, so the app subnets need a route
to the **NAT gateway (paid)**. The S3 gateway endpoint (free) is enough for downloading the release.

## 3. Upload the release

1. Create a bucket `niletech-security-platform-048364544950`: Block all public access on,
   default encryption SSE-S3, versioning on.
2. Upload `niletech-security-platform-1.3.1.zip` **and** `niletech-security-platform-1.3.1.zip.sha256`
   to `releases/` in that bucket. (Build them with `python3 scripts/build_release.py`.) The user data
   refuses to install a package whose checksum doesn't match.

## 4. IAM role for the instance

1. IAM → Policies → Create policy → JSON → paste `deploy/iam-policy.json`. Name it
   `niletech-platform-policy`. The policy is read-mostly; the only changes it allows are the ones
   the platform makes on purpose (archive findings, the response rule, alert subscriptions,
   isolation tags, rollback of isolated instances, drills on `IR-Drill` instances). It explicitly
   denies terminating instances, deleting security controls and any IAM change.
2. IAM → Roles → Create role → trusted entity EC2 → attach `niletech-platform-policy` and
   `AmazonSSMManagedInstanceCore`. Name it `niletech-platform-role`.

If your bucket names differ from `niletech-central-logs-048364544950` and
`niletech-security-platform-048364544950`, change them in the policy first.

## 5. Security group

Create `platform-sg` in `workload-vpc`:

| Direction | Port | Peer | Why |
|---|---|---|---|
| Inbound | 80 | the internal ALB's security group | only if you add the ALB (step 9) |
| Outbound | 443 | 0.0.0.0/0 | AWS APIs through the NAT gateway |
| Outbound | 3306 | `db-sg` | only after the move to RDS (step 11) |

No inbound rule is needed for SSM port forwarding.

## 6. Launch the instance

| Setting | Value |
|---|---|
| AMI | Amazon Linux 2023 |
| Type | `t3.small` (2 GiB). `t3.micro` works for a small team. |
| Subnet | `app-a`, no public IP |
| Security group | `platform-sg` |
| IAM instance profile | `niletech-platform-role` |
| Metadata | IMDSv2 required |
| Storage | 16 GiB gp3, encrypted |
| Tags | `Name=niletech-security-platform` and **`IR-Exclude=true`** |
| User data | the contents of `deploy/user-data.sh` |

`IR-Exclude=true` stops the playbook from isolating the security platform itself if GuardDuty
ever flags it; you get a notification instead.

The user data downloads the release and runs `deploy/install.sh`, which installs nginx and
Python 3.11, the systemd service `niletech-platform` and the nginx site, and starts both.

## 7. Configure

Connect with Session Manager (EC2 → the instance → Connect → Session Manager), then:

```bash
sudo vi /etc/niletech/platform.env       # set NT_WAF_WEB_ACL_ID and NT_CLOUDFRONT_DISTRIBUTION_ID at least
sudo systemctl restart niletech-platform
sudo niletech check                      # tests the database and every AWS integration
```

`niletech check` prints `[ OK ]`, `[SKIP]` (not configured yet) or `[FAIL]` with the reason for
each integration. `docs/configuration.md` explains every setting.

## 8. Open the platform and create the first admin

From your laptop (AWS CLI and the Session Manager plugin installed):

```bash
aws ssm start-session --region eu-north-1 --target i-xxxxxxxxxxxxxxxxx \
  --document-name AWS-StartPortForwardingSession \
  --parameters "portNumber=80,localPortNumber=8080"
```

Open <http://localhost:8080>. The first visit asks for the **setup token**; read it on the
instance with `sudo cat /var/lib/niletech/setup-token`. Create the admin account, scan the QR code
with an authenticator app, and enter the code. The token is deleted once the admin exists.

Then add the team under **Users & roles**. Each person gets a temporary password (shown once), and
must choose their own password and register an authenticator at first sign-in.

## 9. Team access over the VPN (optional, recommended for daily use) (paid)

1. Request an ACM certificate for a name such as `security.niletech.internal` (private hosted zone)
   or a public subdomain you own.
2. Create an **internal** Application Load Balancer in the app subnets, listener HTTPS 443 with the
   certificate and security policy `ELBSecurityPolicy-TLS13-1-2-2021-06` (TLS 1.2 and 1.3 only),
   target group HTTP 80 → the instance, health check path `/healthz`. Turn on
   "Drop invalid header fields".
3. Security groups: ALB inbound 443 from the Client VPN CIDR `10.100.0.0/22` (and `172.16.0.0/16`
   for on-prem); `platform-sg` inbound 80 from the ALB security group.
4. Keep `NT_COOKIE_SECURE=true`.

nginx only answers the Client VPN pool, the on-prem range and `127.0.0.1`; anything else gets 403.

## 10. Log investigation (Athena)

1. Run `docs/athena.sql` in the Athena query editor (workgroup `primary`). Change the bucket name
   if yours differs.
2. Set `NT_ATHENA_DATABASE=niletech_logs` and `NT_ATHENA_OUTPUT` (an S3 prefix the role can write),
   then `sudo systemctl restart niletech-platform`.

## 11. Move to RDS (when the RDS instance exists) (paid)

1. Create RDS for MySQL 8.0 in the data subnets, `db-sg`, storage encrypted, not publicly
   accessible, automated backups on. Let RDS manage the master password in Secrets Manager.
2. `db-sg` inbound 3306 from `platform-sg`; `platform-sg` outbound 3306 to `db-sg`.
3. Create the database and an application user (connect from the instance with the master user):
   ```sql
   CREATE DATABASE cloud_security_monitoring CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_ai_ci;
   CREATE USER 'niletech_app'@'%' IDENTIFIED BY '<long random password>' REQUIRE SSL;
   GRANT SELECT, INSERT, UPDATE, DELETE, CREATE, ALTER, INDEX, REFERENCES ON cloud_security_monitoring.* TO 'niletech_app'@'%';
   ```
4. Store `{"username": "niletech_app", "password": "..."}` in Secrets Manager as
   `niletech/platform-db`.
5. On the instance:
   ```bash
   sudo curl -o /etc/niletech/rds-global-bundle.pem https://truststore.pki.rds.amazonaws.com/global/global-bundle.pem
   # required: the service only connects to RDS over TLS and verifies the certificate
   sudo vi /etc/niletech/platform.env
   #   NT_DB_ENGINE=mysql
   #   NT_DB_HOST=<RDS endpoint>
   #   NT_DB_SECRET_ARN=arn:aws:secretsmanager:eu-north-1:048364544950:secret:niletech/platform-db-xxxxxx
   sudo systemctl stop niletech-platform
   sudo niletech copy-to-mysql            # creates the tables and copies users, incidents and the audit log
   sudo systemctl start niletech-platform
   sudo niletech check
   ```
   The tables follow the project ERD (System Design Part 2), plus the platform tables in
   `backend/migrations/mysql/002_platform.sql`. Keep the SQLite file until you have checked RDS.

## 12. Upgrades

Upload the new zip to `releases/`, then on the instance:

```bash
cd /opt/niletech-release && aws s3 cp s3://niletech-security-platform-048364544950/releases/niletech-security-platform-X.Y.Z.zip release.zip
unzip -q -o release.zip && sudo ./niletech-security-platform-X.Y.Z/deploy/install.sh
```

`install.sh` keeps `/etc/niletech/platform.env` and the database, applies new migrations and keeps
the previous version in `/opt/niletech/*.old` for a quick rollback.

## 13. Backups

- SQLite period: `niletech-backup.timer` writes a consistent copy every night to
  `/var/lib/niletech/backups` (14 kept). Also enable an AWS Backup plan for the instance's EBS
  volume, so a copy exists outside the instance.
- RDS period: automated backups (7 days or more) and a final snapshot before deletion.
- The audit log lives in the database: the backups above cover it.

## 14. Remove

`sudo systemctl disable --now niletech-platform`, terminate the instance, delete the ALB, the
release bucket, the role and the policy. Take a final database backup first if you need the audit log.
