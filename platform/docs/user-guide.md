# User guide

## Signing in

1. Open the platform address your admin gave you (over the VPN), or `http://localhost:8080` with
   SSM port forwarding.
2. Enter your e-mail and password. The first time, you use the temporary password from your admin
   and choose your own: at least 12 characters, mixing three of lower-case, upper-case, digits and
   symbols, not containing your name or e-mail name.
3. The first time, scan the QR code with an authenticator app (Microsoft Authenticator, Google
   Authenticator, Authy) and type the 6-digit code. Afterwards, type the current code at each sign-in.

Five wrong passwords or codes lock the account for 15 minutes; an admin can unlock it sooner.
You are signed out after the idle time your admin chose. Change your password from **Password**
at the bottom of the menu. Lost your phone? Ask an admin for **Reset MFA**.

## What each role sees

Your menu only lists the pages your role can use. Opening another page's address shows
"Access denied" and is recorded in the audit log.

| Role | Pages | Can change |
|---|---|---|
| **Admin** | everything | everything below, plus users, settings and exclusions |
| **SOC Analyst** | Dashboard, Threats, Alarms, Incidents, Log investigation | archive findings, add incident notes, run Athena queries |
| **Incident Responder** | Dashboard, Incidents, Automated response, Response drills | change incident status, roll back isolations, tick runbook steps, add notes, run drills |
| **Network Engineer** | Dashboard, Network security, Edge security | (read-only) |
| **Auditor** | Compliance, Reports | (read-only; can export reports) |

## Pages

- **Dashboard** — active incidents, active findings, alarms, WAF blocks, mean time to detect
  (first event → finding) and to contain (finding → isolation), log-source health.
- **Threats** — GuardDuty findings, synced every minute (**Sync now** forces it). Open a finding for
  its evidence, the instance, and whether it matched the response rule.
- **Incidents** — opened automatically for EC2 findings at or above the response threshold. The
  timeline shows what the playbook did (read from the instance tags and snapshots). Status flow:
  Open → Contained → Investigating → Resolved or False positive (closing needs a reason).
  Two NIST SP 800-61 runbooks: *Compromised EC2 instance* and *Roll back a false positive*.
  **Roll back isolation** puts the original security groups back from the `IR-OriginalSGs` tag;
  re-attach the instance to its Auto Scaling or target group yourself.
- **Automated response** — the EventBridge rule, the Lambda, its runs in the last 24 hours, the
  dead-letter queue, isolated and excluded instances.
- **Response drills** — GuardDuty sample findings (safe, nothing isolated), a C2 DNS lookup on an
  instance tagged `IR-Drill=true` (that instance **will** be isolated), and an unauthorized API call
  (dry run, changes nothing) that the UnauthorizedAPICalls alarm counts.
- **Alarms** — every CloudWatch metric alarm in the region, its state, threshold and who it notifies.
- **Log investigation** — saved Athena queries over VPC Flow Logs and CloudTrail. Athena charges
  per data scanned: pick the shortest time range that answers the question.
- **Network security** — VPCs, subnets, route tables, security groups (rules open to the internet
  are flagged), NACLs, VPN tunnels, Transit Gateway route tables, instances.
- **Edge security** — WAF requests and blocks over 24 hours, rules, top blocked IPs and sampled
  blocked requests (WAF keeps samples for 3 hours), the CloudFront distribution.
- **Compliance** — 19 CIS AWS Foundations Benchmark controls checked against the live account,
  with evidence and remediation. Results are cached for 5 minutes; **Check again** re-runs them.
- **Reports** — incident report, compliance report and operations summary; download as CSV or print
  to PDF. Downloads are recorded in the audit log.
- **Users & roles** (admin) — add users, change roles (the user is signed out at once), disable,
  reset password or MFA, unlock. You can't change your own role or disable the last admin.
- **Audit log** (admin) — sign-ins, failed attempts, access denied, and every change, with filters
  and CSV export.
- **Platform settings** (admin) — response threshold, automatic response, idle sign-out, alert
  recipients, IR-Exclude per instance.
