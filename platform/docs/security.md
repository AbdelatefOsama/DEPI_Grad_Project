# Security design

## Access

- The platform has no public address. nginx answers only the Client VPN pool (`10.100.0.0/22`),
  on-prem (`172.16.0.0/16`) and `127.0.0.1` (SSM port forwarding); the API listens on `127.0.0.1` only.
- **First run**: the first admin can only be created with a one-time setup token written to
  `/var/lib/niletech/setup-token` (mode 0600). The token is removed when the admin exists.
- **Passwords**: PBKDF2-HMAC-SHA256, 600 000 iterations, 16-byte random salt. Minimum 12 characters,
  three character classes, not the user's name or e-mail name, not a common password. Admin-issued
  passwords are random and must be changed at first sign-in.
- **MFA**: TOTP (RFC 6238, 30-second steps, ±1 step), always required. A code can't be used twice,
  even by two requests at the same moment (the time step is claimed atomically).
  Enrolment proves possession of the new secret before it is saved.
- **Lockout**: 5 failed passwords or codes (counted together until a complete sign-in) lock the
  account for 15 minutes. Each attempt is reserved atomically *before* it is checked, so parallel
  requests can't exceed the limit. Sign-in, MFA and password routes are limited per address in the
  service (30 per 5 minutes) and in nginx (10 per minute). Unknown e-mails get the same answer and
  take the same time; a disabled account is only reported after the right password.
- **Rate limits**: 300 requests per minute per user overall, and tighter per-user limits on Athena
  queries, drills, sync, exports, user resets and compliance refreshes. Limit hits are audited.
- **Sessions**: 256-bit random tokens in an `HttpOnly`, `SameSite=Strict`, `Secure` cookie named
  `__Host-nt_session` (no sibling host or plain-HTTP page can set it); only the
  SHA-256 is stored. A new token is issued after MFA (no session fixation). Idle timeout (admin
  setting) and an absolute lifetime (`NT_SESSION_HOURS`). Role changes, disabling, password and MFA
  resets end the user's sessions at once. Background polling does not keep an idle session alive.
- **CSRF**: every state-changing request needs the `X-NileTech-Request` header (which a browser can't
  send cross-site without a CORS pre-flight that is never granted) and a matching `Origin`.

## Authorisation

- One table (`backend/niletech/access.py`) maps roles to pages and actions. **The server checks it on
  every API call**; the front end only uses it to decide what to draw. Pages a role can't open are
  not in its menu, and actions it can't take are not rendered.
- Denied requests return 403 and write an `access_denied` row to the audit log.
- Admins can't change their own role or disable themselves, and the last active admin is protected.

## Audit log

Sign-ins (success, wrong password, wrong code, lockout, disabled), sign-outs, MFA enrolment,
password changes, access denied, every incident change, notes, runbook steps, rollbacks, finding
archives, Athena queries, drills, user changes, settings changes, exclusions and exports — with the
actor, the source IP and the outcome. Rows are written by the server; the UI has no way to edit them.
Control characters are removed from every value before it is stored or logged, so no input can
forge log lines.

## Browser protections

Strict Content-Security-Policy (`default-src 'self'`, no inline scripts or styles, no third-party
hosts: fonts and the QR library are served by the platform), `X-Frame-Options: DENY`, HSTS,
`nosniff`, `Referrer-Policy: no-referrer`, `Cross-Origin-Opener-Policy: same-origin`. All text from
AWS or users is escaped before it reaches the page. CSV exports neutralise spreadsheet formulas.

## AWS permissions

`deploy/iam-policy.json` is least privilege: read access for the pages, and only these changes:
archive/unarchive GuardDuty findings and create sample findings; update, enable or disable the one
response rule; manage subscriptions of the one alert topic; **create only the `IR-Exclude` tag**
and remove the isolation tags (always with named keys, so it can't wipe an instance's tags);
restore security groups **only on instances tagged `Compromised=true`** — a tag the platform can't
set itself; run the drill command **only on instances tagged `IR-Drill=true`**; run Athena queries
and **write only under `athena-results/`** of the log bucket. An explicit deny blocks terminating
instances, deleting security groups, VPCs or S3 objects, changing bucket policies, stopping
CloudTrail, deleting the detector or the rule, and any IAM change.

## Data

The database holds users (password hashes and TOTP secrets), sessions (token hashes), the audit log,
GuardDuty findings and the incident register. Keep it encrypted at rest: encrypted EBS for SQLite,
encrypted RDS later. Connections to RDS always use TLS with certificate and host-name checks
(`NT_DB_CA_BUNDLE`); credentials come from Secrets Manager and are fetched again after rotation.
A daily backup is kept on the instance (`niletech backup`).

## Service hardening

The service runs as the unprivileged `niletech` user under systemd with `NoNewPrivileges`,
`ProtectSystem=strict`, `ProtectHome`, `PrivateTmp`, `PrivateDevices`, no capabilities, a
`@system-service` syscall filter, and write access only to `/var/lib/niletech`.

## Known limits

- TOTP secrets are stored in the database unencrypted at the application level; they rely on EBS/RDS
  encryption at rest and on database access control.
- Rate limits are kept in memory per instance and reset when the service restarts.

- One instance. Background sync runs in the service; for two or more instances behind the ALB, run
  the sync on one of them only (set `NT_SYNC_INTERVAL` very high on the others) and use RDS.
- The platform follows the isolate-instance Lambda through tags; it does not replace the Lambda.
