# Changelog

## 1.3.1 — 2026-12-07 · WAF numbers every minute

- The dashboard's "WAF blocked" tile and the Edge security page now refresh AWS WAF figures every
  minute (metrics were cached for 5 minutes, sampled blocked requests for 2 minutes; the Edge page
  reloaded every 5 minutes). CloudWatch itself publishes WAF metrics with a delay of about 1–3 minutes.

## 1.3.0 — 2026-11-25 · database for the NileTech Store

- New admin command `niletech provision-app-db DATABASE USER`: creates an application database on the
  RDS instance and a user that can sign in **only with IAM database authentication over TLS**
  (`IDENTIFIED WITH AWSAuthenticationPlugin AS 'RDS' REQUIRE SSL`), with SELECT, INSERT, UPDATE, DELETE,
  CREATE, ALTER, INDEX and REFERENCES on that database alone. Names are validated; the action is audited.
  Terraform runs it at the platform's first boot for the NileTech Store (`niletech_store` / `store_app`).
- 2 new tests (`backend/tests/test_provision.py`).

## 1.2.2 — 2026-11-25

- Network → **Hybrid connectivity** (was "VPN & Transit Gateway") shows what the account really has:
  AWS Site-to-Site VPN and Transit Gateway panels only when they exist, otherwise the strongSwan IPsec
  gateways (instances tagged `Role=vpn-gateway`) and the active VPC peering connections. No more empty
  "No Site-to-Site VPN" / "No Transit Gateway route tables" placeholders on accounts that can't have them.
- Health check "Site-to-Site VPN" is now "VPN" and covers both kinds.
- Incident timeline says "Threat detector finding raised" instead of "GuardDuty finding raised" when
  the threat detector is the source.

## 1.2.1 — 2026-11-23

- Threat detector health showed "DNS query logging on 0 VPC(s)" while all four Route 53 Resolver
  query-log associations were Active. The platform now lists the associations and counts the ACTIVE
  ones itself instead of relying on the API's Status filter. (`tests/test_detector_status.py`)
- The C2 DNS drill's result said "expect a GuardDuty finding within about 15 minutes" even with the
  threat detector; it now says a threat-detector finding within about a minute.

## 1.2.0 — 2026-11-21 · accounts kept in Terraform

- New setting `NT_USER_ROSTER_PARAMETER`: the platform reads a user list (e-mail, name, role) that
  Terraform keeps in SSM (`platform_users` in `users.auto.tfvars` → `/niletech/platform/users`) at
  start-up and every 5 minutes. Listed accounts are created with their role and a temporary password,
  and a listed account's role follows the list. Accounts outside the list are never touched, nothing is
  deleted, and the last active admin is never demoted. So the accounts and roles come back by themselves
  whenever the infrastructure is re-created.
- `sudo niletech sync-users` applies the list now and shows the temporary passwords not used yet
  (kept in `/var/lib/niletech/initial-passwords`, mode 0600, forgotten once changed).
  `niletech check` reports the list.
- Users page: listed accounts carry a **Terraform** badge and their role can't be changed there
  (the server refuses it too); a panel shows the list and any bad entries.
- First-run setup is offered while there is no active admin (before: while there was no account),
  so a list without an admin still gets one; setup refuses an e-mail that already has an account.
- IAM policy: `ssm:GetParameter` on `parameter/niletech/platform/users` only.
- 9 new tests (`backend/tests/test_roster.py`).

## 1.1.0 — 2026-11-18 · accounts without GuardDuty

AWS accounts created with the new sign-up experience (free plan "projects") block Amazon GuardDuty,
Transit Gateway and Site-to-Site VPN through AWS-managed service control policies.

- New setting `NT_FINDINGS_SOURCE=detector`: threat findings come from the NileTech threat-detector
  Lambda (DNS query logs, VPC Flow Logs, CloudTrail) through the DynamoDB table `niletech-findings`,
  in the GuardDuty finding format. Threats, incidents, archive, sample-finding drills, compliance
  check 4.16 and the health panel work with either source; the interface names the active source.
- The health panel recognises self-managed strongSwan VPN gateways (instances tagged `Role=vpn-gateway`).
- IAM policy: read and archive detector findings, invoke the detector for sample findings,
  list Route 53 Resolver query-log associations.
- 7 new tests (`backend/tests/test_detector_source.py`) run the platform with every GuardDuty call denied.

## 1.0.1 — 2026-11-14 · security review

Fixes from the security review (`docs/security-review.md`); each has a regression test in
`backend/tests/test_security.py`.

- **High** · Parallel requests could test far more than 5 MFA codes or passwords before the lock
  (16 of 30 codes, 25 of 25 passwords in the test). Attempts are now reserved atomically before the
  check, failures carry across the password and MFA steps, and the MFA, enrolment and password
  routes are rate-limited per address.
- **High** · The IAM policy let the platform write anywhere in the central log bucket (CloudTrail
  and Flow Logs). Writes are now limited to `athena-results/`, and deleting objects is denied.
- **High** · The IAM policy let the platform tag any instance `Compromised=true` (which unlocked
  changing its security groups) and delete every tag of any instance. It can now only create
  `IR-Exclude` and remove the isolation tags, always with named keys.
- **Medium** · One TOTP code sent twice at once could open two sessions; the time step is now
  claimed atomically.
- **Medium** · Connections to RDS now require TLS with certificate and host-name checks; the
  service refuses to start without the CA bundle.
- **Medium** · After RDS rotates the managed secret, the service fetches it again instead of failing.
- **Medium** · Control characters in sign-in names and other values could forge lines in the
  service log; they are now removed. The sign-out reason is no longer free text.
- **Medium** · Per-user limits on Athena queries, drills, sync, exports, user resets and compliance
  refreshes, and 300 requests per minute per user overall; nginx limits sign-in to 10 per minute
  per address. Limit hits are audited.
- **Medium** · Session cookies are `Secure` by default and named `__Host-nt_session`.
- **Medium** · Database connections are closed after each request.
- **Medium** · EC2 user data checks the release checksum before installing.
- **Medium** · Daily database backup (`niletech backup`, systemd timer, 14 kept, mode 0600).
- **Low** · A disabled account is only reported after the right password; `/api/health` no longer
  shows the version; malformed `Content-Length` is rejected and slow clients time out after 30 s;
  Athena IP and instance parameters accept ASCII only.

## 1.0.0 — 2026-11-12

First production release.

- Backend service (Python 3.11, standard library + boto3) that reads live data from GuardDuty,
  EventBridge, Lambda, CloudWatch, SQS, SNS, EC2, WAF, CloudFront, Athena, IAM, CloudTrail and RDS.
- Incident register following the project ERD, kept in step with GuardDuty and the
  isolate-instance playbook; SQLite until RDS exists, MySQL on RDS after (`copy-to-mysql`).
- First-run setup with a one-time token; no default or demo accounts.
- Sign-in with PBKDF2 passwords and mandatory TOTP MFA (QR enrolment), lockout, server-side
  sessions, idle timeout, CSRF protection.
- Five roles enforced by the server on every call; pages and actions outside a role are hidden
  and refused (403) and recorded in the audit log.
- Pages: dashboard, threats, incidents (runbooks, notes, rollback), automated response, alarms,
  log investigation (Athena), network security, edge security, CIS compliance, reports, response
  drills, users & roles, audit log, platform settings.
- Deployment: install script, hardened systemd unit, nginx with strict CSP and network allow-list,
  least-privilege IAM policy, EC2 user data; dependencies, fonts and libraries are self-hosted.
