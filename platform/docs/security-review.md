# Security review — November 2026 (release 1.0.1)

Scope: the whole repository at 1.0.0 — backend service, front end, nginx, systemd, installer, EC2
user data and IAM policy — reviewed for secrets and API keys, authentication and MFA, permissions,
input validation, SQL injection, XSS, HTTPS and sessions, CSRF, rate limiting, dependencies,
backups and security logs. No production environment was touched: everything was tested against
an emulated AWS account (moto), SQLite, MariaDB 10.11 and nginx 1.24 on a test machine.

Each fixed finding has a regression test in `backend/tests/test_security.py` (25 tests). Run against
the 1.0.0 code, 22 of them fail; on 1.0.1 all 25 pass, together with the 27 earlier tests, on both
SQLite and MariaDB.

## Findings, most severe first

| # | Severity | Area | Where | Problem | Status |
|---|---|---|---|---|---|
| H1 | **High** | Authentication / MFA, rate limiting | `backend/niletech/auth.py` (`_fail`, `verify_mfa`, `enrol_finish`, `login`) | The failure counter was read at the start of a request and written at the end, and the lock was checked before the guess. Parallel requests all saw the old count: in the test, **16 of 30** parallel MFA codes and **25 of 25** parallel passwords were checked before the lock. The MFA and enrolment routes had no per-address limit, and re-entering the password between MFA guesses was not counted against the same budget. | Fixed: an attempt is reserved with one atomic `UPDATE … WHERE failed_attempts < 5 AND not locked` before the check; failures carry across password and MFA until a full sign-in; MFA, enrolment and password routes are limited per address (service and nginx). |
| H2 | **High** | Permissions (AWS) | `deploy/iam-policy.json` (`AthenaReadLogs`) | The platform role had `s3:PutObject` on the whole central log bucket, so a compromised platform could overwrite CloudTrail and Flow Log files. | Fixed: writes only under `athena-results/`; `s3:DeleteObject`, bucket-policy and lifecycle changes explicitly denied. |
| H3 | **High** | Permissions (AWS) | `deploy/iam-policy.json` (`IsolationTags`) | (a) `ForAllValues` with no tag keys in the request evaluates true, so `DeleteTags` without keys (delete every tag) was allowed on any instance. (b) The role could tag any instance `Compromised=true`, which unlocked `ModifyInstanceAttribute` on it — i.e. change any instance's security groups. | Fixed: `CreateTags` only for `IR-Exclude`; `DeleteTags` only for the isolation tags; both require named keys (`Null: aws:TagKeys = false`). |
| M1 | Medium | MFA | `auth.py` (`verify_mfa`) | The used time step was saved non-atomically, so one code sent by two requests at once opened two sessions. | Fixed: the step is claimed with `UPDATE … WHERE last_totp_step < ?`; only one request wins. |
| M2 | Medium | Encryption in transit | `backend/niletech/db.py`, `config.py` | TLS to RDS was used only if the CA file happened to exist, and the host name was never checked. A missing file meant a plain-text connection without warning. | Fixed: TLS with certificate and host-name verification is required; the service refuses to start without the CA bundle. `NT_DB_TLS=false` is accepted only for a local database. |
| M3 | Medium | Security logs | `backend/niletech/audit.py`, `api.py` (logout) | The e-mail typed at sign-in (unauthenticated) and other values went into the audit table and the service log as-is: a newline could forge log lines. The sign-out reason was free text. | Fixed: control characters removed from every audited value; log values quoted; sign-out reason is a fixed value. |
| M4 | Medium | Rate limiting | `backend/niletech/api.py`, `auth.py` | No limits on signed-in actions: Athena queries (cost money), compliance refresh (~30 AWS calls and an IAM credential report), drills, sync, exports, user resets — and denied requests could flood the audit log. | Fixed: 300 requests/min per user overall plus per-route limits (e.g. 20 Athena queries per 10 min); limit hits are audited as `rate_limited`. nginx adds per-address limits. |
| M5 | Medium | Sessions / HTTPS | `config.py`, `auth.py` | `Secure` cookies were off by default in code (on only through the env template). | Fixed: `Secure` by default; cookie renamed `__Host-nt_session` (no `Domain`, `Path=/`, HTTPS only). |
| M6 | Medium | Availability | `server.py`, `app.py` | Each request thread opened a database connection and never closed it; against RDS this can exhaust connections. | Fixed: the connection is closed after every request. |
| M7 | Medium | Secrets | `db.py` | The RDS-managed secret was cached forever; after RDS rotates it (every 7 days by default) the service could no longer connect. | Fixed: on "access denied" the secret is fetched again once. |
| M8 | Medium | Supply chain | `deploy/user-data.sh` | The release zip was installed without checking it. | Fixed: the `.sha256` is downloaded and checked before installing. |
| M9 | Medium | Backups | (missing) | Backups were only described in the docs. | Fixed: `niletech backup` (online, consistent, integrity-checked, mode 0600, 14 kept) and a daily systemd timer. |
| L1 | Low | Authentication | `auth.py` (`login`) | "Account disabled" was returned before the password check, revealing the account and its state. | Fixed: shown only after the right password. |
| L2 | Low | Information disclosure | `api.py` (`/api/health`) | The public health check returned the version and database engine. | Fixed: returns `{"status": "ok"}` only. |
| L3 | Low | Input validation | `server.py` | A negative or non-numeric `Content-Length` raised an unhandled error; slow clients could hold a thread forever. | Fixed: 400 and connection closed; 30-second socket timeout. |
| L4 | Low | Input validation | `services/investigation.py` | IP and instance patterns accepted non-ASCII digits (no injection was possible: values never contain quotes). | Fixed: ASCII-only patterns. |
| L5 | Low | SQL robustness | `db.py` | On MySQL, a literal `%` in a statement broke it (PyMySQL formatting). No current query has one; found while testing. | Fixed: `%` escaped before formatting. |

## Areas checked with no problem found

- **Secrets / API keys**: none in the repository (only test values such as `testing` for the AWS
  emulator). The app uses the EC2 instance role; database credentials come from Secrets Manager;
  `platform.env` is 0640 and the setup token 0600.
- **SQL injection**: every value is a bound parameter; the only formatted parts of statements are
  integers checked with `isdigit()` and fixed table names. Athena queries are fixed templates with
  validated parameters.
- **XSS**: the front end never builds HTML from strings: `html```…``` escapes every value; `raw()` is
  only used for SVG built from numbers. CSP `script-src 'self'` with no inline code.
- **CSRF**: custom request header plus `Origin` check on every state-changing call;
  `SameSite=Strict` cookie.
- **Permissions (application)**: the server enforces the role table on every route; 403s are audited.
- **Dependencies**: `pip-audit` reports no known vulnerabilities for `requirements.txt` (boto3 1.44.1,
  PyMySQL 1.1.1) or `requirements-dev.txt`; the front end has one library (qrcode-generator 1.4.4),
  served by the platform itself.

## Not fixed — follow-up needed

| Severity | Item | Why not now / what to do |
|---|---|---|
| Medium | TOTP secrets are stored unencrypted in the database (protected only by EBS/RDS encryption and DB access). | Needs an encryption key outside the database (KMS). Plan: envelope-encrypt `mfa_secret` with a KMS key the instance role can use. |
| Medium | No step-up re-authentication for the riskiest admin actions (making someone admin, turning off automatic response). | Product decision: ask for a fresh MFA code before these actions. |
| Medium | Security logs stay on the instance (database + journald). | Ship the journal and a daily audit export to CloudWatch Logs with retention and a metric alarm on failed sign-ins / `access_denied`. |
| Low | After 5 failures, a locked account answers differently from an unknown e-mail (account enumeration). | Accept, or answer unknown e-mails with the same lock message after 5 attempts. |
| Low | Rate limits are in memory, per instance, reset on restart. With SSM port forwarding everyone shares `127.0.0.1` at the nginx sign-in limit (10/min). | Fine for one instance and a small team; move limits to the database or ElastiCache if you scale out. |
| Low | ALB → instance traffic is HTTP inside the VPC. | Optional: TLS on nginx with a self-signed or private-CA certificate and an HTTPS target group. |
| — | Nothing was run against the real AWS account. | After deploying 1.0.1: `sudo niletech check`, then a penetration test of the VPN-reachable endpoint. |

A clean test run means the cases above are covered; it doesn't prove there are no other weaknesses.
