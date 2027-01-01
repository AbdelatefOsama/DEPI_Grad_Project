# Configuration

The service reads `/etc/niletech/platform.env` (template: `deploy/platform.env.example`).
After a change: `sudo systemctl restart niletech-platform`, then `sudo niletech check`.

## Service

| Variable | Default | Meaning |
|---|---|---|
| `NT_LISTEN_HOST` | `127.0.0.1` | Address the API listens on. Keep it local; nginx is the only client. |
| `NT_LISTEN_PORT` | `8080` | API port. Change `deploy/nginx.conf` too if you change it. |
| `NT_COOKIE_SECURE` | `true` | Send the session cookie only over HTTPS. Browsers treat `http://localhost` as secure, so SSM port forwarding works. Set `false` only for plain-HTTP access. |
| `NT_SESSION_HOURS` | `12` | Absolute session lifetime, 1–24 hours. The idle timeout (15/30/60 min) is set by an admin in **Platform settings**. |
| `NT_SYNC_INTERVAL` | `60` | Seconds between GuardDuty syncs (minimum 30). |
| `NT_SYNC_ENABLED` | `true` | Set `false` on extra instances so only one runs the GuardDuty sync. |
| `NT_LOG_LEVEL` | `INFO` | `DEBUG`, `INFO`, `WARNING`. Logs go to the journal: `journalctl -u niletech-platform`. |

## Database

| Variable | Default | Meaning |
|---|---|---|
| `NT_DB_ENGINE` | `sqlite` | `sqlite` until RDS exists, then `mysql`. |
| `NT_SQLITE_PATH` | `/var/lib/niletech/platform.db` | SQLite file (WAL mode). |
| `NT_DB_HOST` / `NT_DB_PORT` / `NT_DB_NAME` | — / `3306` / `cloud_security_monitoring` | RDS endpoint and schema. |
| `NT_DB_SECRET_ARN` | — | Secrets Manager secret with `username` and `password` (preferred). |
| `NT_DB_USER` / `NT_DB_PASSWORD` | — | Only if you don't use a secret. Keep the env file at mode 0640. |
| `NT_DB_CA_BUNDLE` | `/etc/niletech/rds-global-bundle.pem` | RDS CA bundle. Required: the service won't start on MySQL without it. |
| `NT_DB_TLS` | `true` | TLS to the database with certificate and host-name checks. `false` is accepted only for a database on the same machine (tests). |

## AWS

| Variable | Default | Meaning |
|---|---|---|
| `NT_AWS_REGION` | `eu-north-1` | Region of GuardDuty, the VPCs and the response pipeline. |
| `NT_FINDINGS_SOURCE` | `guardduty` | `guardduty`, or `detector` for accounts where GuardDuty is not available (AWS free-plan projects): findings then come from the NileTech threat-detector Lambda through a DynamoDB table. |
| `NT_FINDINGS_TABLE` | `niletech-findings` | DynamoDB table written by the threat detector (`detector` source only). |
| `NT_DETECTOR_FUNCTION` | `threat-detector` | Threat-detector Lambda: health check and sample findings (`detector` source only). |
| `NT_GUARDDUTY_DETECTOR_ID` | found automatically | Set only if the region has more than one detector. |
| `NT_EVENT_RULE` / `NT_EVENT_BUS` | `guardduty-high-ec2` / `default` | Response rule. Its severity threshold is read from and written to the rule's event pattern. |
| `NT_ISOLATE_FUNCTION` | `isolate-instance` | Playbook Lambda (configuration, metrics, logs). |
| `NT_DLQ_NAME` | `isolate-instance-dlq` | Dead-letter queue of the rule target. |
| `NT_SNS_TOPIC_ARN` | — | Alert topic. Alert recipients are its e-mail subscriptions. |
| `NT_WAF_WEB_ACL_NAME` / `NT_WAF_WEB_ACL_ID` | — | Web ACL in front of CloudFront (WAF console → Global). |
| `NT_WAF_SCOPE` | `CLOUDFRONT` | `REGIONAL` for an ACL on an ALB instead. |
| `NT_CLOUDFRONT_DISTRIBUTION_ID` | — | Distribution shown on Edge security. |
| `NT_ATHENA_WORKGROUP` | `primary` | Workgroup for queries. |
| `NT_ATHENA_DATABASE` | — | Empty hides Log investigation behind a "not set up" notice. |
| `NT_ATHENA_OUTPUT` | — | Result location, unless the workgroup enforces one. |
| `NT_ATHENA_FLOW_TABLE` / `NT_ATHENA_TRAIL_TABLE` | `vpc_flow_logs` / `cloudtrail_logs` | Tables from `docs/athena.sql`. |
| `NT_DRILL_TAG` | `IR-Drill` | Instances tagged `<tag>=true` can run the C2 DNS drill. |

## Accounts kept in Terraform

| Variable | Default | Meaning |
|---|---|---|
| `NT_USER_ROSTER_PARAMETER` | empty | SSM parameter holding the user list from Terraform (`platform_users`, written to `/niletech/platform/users`). |

With a user list, every listed e-mail gets an account with the listed role, at start-up and every 5 minutes.
The list wins: a listed account's role is changed back if it differs, and the Users page doesn't offer to change it.
Accounts that aren't listed are left alone, and nothing is ever deleted. A new account gets a temporary password
that must be changed at the first sign-in; read it on the server with `sudo niletech sync-users`. If the list names
no admin, the first admin is still created with the setup token.

Because the list lives in Terraform, the accounts and their roles come back by themselves after the infrastructure
is destroyed and created again. Passwords and authenticators are new each time, because they live in the database.

## Settings kept in the platform

Changed by an admin in **Platform settings**, recorded in the audit log:

- **Response threshold** (4.0–9.0, step 0.5) — written to the EventBridge rule.
- **Automatic response on/off** — enables or disables the EventBridge rule.
- **Idle sign-out** — 15, 30 or 60 minutes.
- **Alert recipients** — SNS e-mail subscriptions (AWS asks each new address to confirm).
- **IR-Exclude** per instance — the `IR-Exclude=true` tag.

MFA is always required and can't be turned off.
