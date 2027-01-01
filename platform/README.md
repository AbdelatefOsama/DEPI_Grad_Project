# NileTech Cloud Security Platform

Security operations platform for the NileTech AWS environment: one place to watch threats, handle
incidents, follow the automated response, investigate logs, review network and edge security,
check compliance, and run response drills — with role-based access, mandatory MFA and a full audit log.

Built for the DEPI graduation project **Secure AWS Network Architecture & Hybrid Connectivity**
(centralised logging, threat detection and automated incident response).
Team: Abdelatef Osama (team leader), Mazen Nasr, Mohamed Bondok, Mayada Mohamed, Anton Philip ·
Instructor: Ahmed Attia.

## What it does

| Area | Reads from AWS | People can |
|---|---|---|
| Dashboard | GuardDuty, CloudWatch, WAF, CloudTrail, VPC Flow Logs, VPN | see what needs attention, MTTD and MTTC |
| Threats | GuardDuty findings (synced every minute) | read evidence, archive findings |
| Incidents | incident register + instance tags and snapshots left by `isolate-instance` | move status, follow NIST 800-61 runbooks, add notes, roll back an isolation |
| Automated response | EventBridge rule, Lambda config, metrics and logs, DLQ | see every run and failure |
| Alarms | CloudWatch metric alarms | — |
| Log investigation | Athena over VPC Flow Logs and CloudTrail | run saved, parameter-checked queries |
| Network / Edge security | VPCs, SGs, NACLs, routes, VPN, Transit Gateway, WAF, CloudFront | spot risky rules, see blocked attacks |
| Compliance | 19 CIS AWS Foundations v3.0 controls on the live account | export evidence |
| Response drills | GuardDuty sample findings, SSM, CloudTrail | test detection and response safely |
| Administration | — | manage users and roles, read the audit log, change response settings |

There are no demo accounts and no sample data: the first admin is created at first run with a
one-time setup token from the server.

## Architecture

```mermaid
flowchart LR
  U[Team over Client VPN<br/>or SSM port forwarding] --> ALB[internal ALB · HTTPS]
  ALB --> N[nginx<br/>static UI · CSP · allow-list]
  N -->|/api| S[niletech-platform<br/>Python 3.11 service]
  S -->|instance role| AWS[(GuardDuty · EventBridge · Lambda · CloudWatch<br/>SQS · SNS · EC2 · WAF · CloudFront · Athena)]
  S --> DB[(SQLite now<br/>RDS MySQL later)]
```

- `backend/` — the service: standard-library HTTP server, boto3, SQLite or MySQL. The incident
  register uses the project ERD (`backend/migrations/*/001_incident_register.sql`).
- `frontend/` — static ES modules, no build step, no third-party hosts.
- `deploy/` — `install.sh`, systemd unit, nginx site, IAM policy, environment template, EC2 user data.
- `docs/` — everything needed to run it.

## Quick start

On AWS (Amazon Linux 2023, private subnet): follow **[docs/deployment.md](docs/deployment.md)** —
upload the release to S3, create the IAM role from `deploy/iam-policy.json`, launch the instance
with `deploy/user-data.sh`, open it through SSM port forwarding and create the first admin.

On a laptop, against an emulated AWS account (development only):

```bash
cd backend && pip install -r requirements-dev.txt && python3 tests/dev_server.py 8099
```

## Documentation

| Document | For |
|---|---|
| [Deployment guide](docs/deployment.md) | installing on AWS, VPN access, Athena, moving to RDS, upgrades |
| [Configuration](docs/configuration.md) | every setting in `/etc/niletech/platform.env` |
| [User guide](docs/user-guide.md) | what each role sees and does |
| [Operations runbook](docs/operations.md) | daily checks, commands, troubleshooting, break-glass |
| [Security design](docs/security.md) | authentication, sessions, RBAC, audit, IAM, hardening |
| [Security review](docs/security-review.md) | findings of the November 2026 review, fixes and follow-ups |
| [API reference](docs/api.md) | every endpoint and who may call it |
| [Development](docs/development.md) | local run, tests, release build |

## Release

`python3 scripts/build_release.py` builds `dist/niletech-security-platform-<version>.zip` with the
Python dependencies vendored, plus a SHA-256 checksum. See [CHANGELOG.md](CHANGELOG.md) and
third-party licences in [NOTICE.md](NOTICE.md).
