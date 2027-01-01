# Secure AWS Network Architecture & Hybrid Connectivity

**Extended with Centralized Logging, Threat Detection & Automated Incident Response**

DEPI – AWS Security Cloud Computing Track – Graduation Project 2

## Overview

A secure, multi-tier AWS network that connects to a simulated on-premises site, is protected at the edge, and can detect and contain attacks automatically:

- **Network:** segmented VPC (public / app / data tiers), EC2, ALB, RDS, SSM access, VPC peering, VPC endpoints, PrivateLink, Transit Gateway, Site-to-Site VPN and Client VPN.
- **Edge security:** CloudFront + S3 (Origin Access Control), AWS WAF, Route 53 health checks, DDoS mitigation plan.
- **Centralized logging:** CloudTrail, VPC Flow Logs, ALB and WAF logs in one encrypted S3 bucket and CloudWatch Logs, queried with Athena.
- **Detection & response:** GuardDuty and CloudWatch alarms; EventBridge + Lambda automatically isolate a compromised EC2 instance, snapshot it and notify the team.
- **Monitoring:** one CloudWatch dashboard for the whole infrastructure.
- **Infrastructure as Code:** everything built with Terraform.

## Team

| Name |
| --- |
| Abdelatef Osama (Team Leader) |
| Mazen Nasr |
| Mohamed Bondok |
| Mayada Mohamed |
| Anton Philip |

**Instructor:** Ahmed Attia

## Deliverables

| # | Deliverable | Due | Status | Location |
| --- | --- | --- | --- | --- |
| 1 | Project Planning & Management | 16 Oct 2026 | Ready | [docs/01-project-planning](docs/01-project-planning) |
| 2 | Literature Review | 16 Oct 2026 | Ready | [docs/02-literature-review](docs/02-literature-review) |
| 3 | Requirements Gathering | 16 Oct 2026 | Ready | [docs/03-requirements](docs/03-requirements) |
| 4 | System Analysis & Design | 6 Nov 2026 | Ready | [docs/04-system-design](docs/04-system-design) |
| 5 | Implementation (source code) | 26 Nov 2026 | Deployed and tested | [terraform](terraform), [lambda](lambda), [platform](platform), [apps/store](apps/store), [athena-queries](athena-queries) |
| 6 | Testing & Quality Assurance | 1 Dec 2026 | Run on 7 Dec 2026, no test failed | [plan](docs/05-testing/validation-tests.md), [results](docs/05-testing/validation-results-2026-12-07.md), [tests](tests), [evidence](evidence) |
| 7 | Final Presentation & Reports | 1 Dec 2026 | Ready | [docs/06-final-presentation](docs/06-final-presentation) |

## Repository structure

```
DEPI_Grad_Project/
├── docs/                      DEPI documentation deliverables (PDF)
│   ├── 01-project-planning/
│   ├── 02-literature-review/
│   ├── 03-requirements/
│   ├── 04-system-design/
│   ├── 05-testing/
│   └── 06-final-presentation/
├── terraform/
│   ├── modules/               one module per project area
│   │   ├── vpc-core/
│   │   ├── hybrid-connectivity/
│   │   ├── edge-security/
│   │   ├── centralized-logging/
│   │   ├── detection-response/
│   │   ├── monitoring-dashboard/
│   │   ├── security-platform/
│   │   └── account-baseline/
│   ├── environments/account/  account-wide baseline (apply once, keep)
│   └── environments/lab/      root module that wires the modules together
├── lambda/isolate-instance/   automated incident response playbook (Python) and its tests
├── lambda/threat-detector/    threat detection where GuardDuty is blocked (free-plan accounts)
├── platform/                  NileTech security platform source (build the release zip with build_release.py)
├── apps/store/                NileTech Store, the web application behind CloudFront
├── tests/                     automated validation tests, run from AWS CloudShell
├── scripts/                   preflight check of an AWS account
├── athena-queries/            saved queries for CloudTrail and Flow Logs
├── release/                   NileTech security platform release zip (built, not committed)
└── evidence/                  screenshots and test reports per run
```

## Branching strategy

- `main` holds reviewed, working code and final documents only.
- Each member works on a feature branch, e.g. `feature/vpc-core`, `feature/centralized-logging`, `docs/system-design`.
- Changes reach `main` through a pull request reviewed by the team leader.
- Commit messages describe the change, e.g. `Add NAT gateway and private route tables to vpc-core`.

## Security rules for this repository

- Never commit AWS access keys, `.tfstate` or `.tfvars` files (already blocked by `.gitignore`).
- Use temporary credentials (IAM Identity Center / `aws sso login`).
- Run `terraform destroy` after every lab session to avoid charges.

## Deploy

See **[terraform/README.md](terraform/README.md)**: prerequisites, cost, `terraform apply`, opening the
security platform, and `terraform destroy`. After deploying, run the tests in
[docs/05-testing/validation-tests.md](docs/05-testing/validation-tests.md).

Playbook unit tests (no AWS account needed):

```bash
pip install boto3 moto
python -m unittest discover -s lambda/isolate-instance/tests
python -m unittest discover -s lambda/threat-detector/tests
```

Check what an AWS account allows before deploying: `scripts/preflight.cmd` (Windows) prints
`[ OK ]` / `[DENY]` for every service the project uses.
