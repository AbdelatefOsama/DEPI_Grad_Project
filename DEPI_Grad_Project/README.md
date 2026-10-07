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
| 4 | System Analysis & Design | 6 Nov 2026 | Not started | [docs/04-system-design](docs/04-system-design) |
| 5 | Implementation (source code) | 26 Nov 2026 | Not started | [terraform](terraform), [lambda](lambda) |
| 6 | Testing & Quality Assurance | 1 Dec 2026 | Not started | [docs/05-testing](docs/05-testing) |
| 7 | Final Presentation & Reports | 1 Dec 2026 | Not started | [docs/06-final-presentation](docs/06-final-presentation) |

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
│   │   └── monitoring-dashboard/
│   └── environments/lab/      root module that wires the modules together
├── lambda/isolate-instance/   automated incident response playbook (Python)
├── athena-queries/            saved queries for CloudTrail and Flow Logs
└── evidence/                  screenshots and test outputs per lab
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

Setup, configuration and execution instructions will be added with the implementation.
