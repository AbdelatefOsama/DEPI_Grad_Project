# Operations runbook

## Daily checks

- Dashboard: the sync pill says **Synced … ago** and the log sources are green.
- Automated response: the dead-letter queue is empty. A message there is a finding the playbook
  could not handle: isolate that instance by hand (EC2 → Security → Change security groups →
  `quarantine-sg`) and look at the Lambda error under **Recent runs**.

## Service commands (on the instance, through Session Manager)

| Task | Command |
|---|---|
| Status | `systemctl status niletech-platform nginx` |
| Logs (live) | `journalctl -u niletech-platform -f` |
| Restart | `sudo systemctl restart niletech-platform` |
| Check configuration and every AWS integration | `sudo niletech check` |
| Health (API + database) | `curl -s http://127.0.0.1/healthz` |
| Apply database migrations | `sudo niletech migrate` (install.sh does it) |
| Back up the database now | `sudo niletech backup` (a timer does it daily at 02:15 UTC; 14 kept in `/var/lib/niletech/backups`) |
| Restore a backup | `sudo systemctl stop niletech-platform`, copy the backup over `/var/lib/niletech/platform.db` (owner `niletech`, mode 0600), remove `platform.db-wal` and `platform.db-shm`, start the service |
| Unlock an account | `sudo niletech unlock name@niletech.example` |
| Reset someone's MFA (e.g. the only admin lost their phone) | `sudo niletech reset-mfa name@niletech.example` |

Commands run on the server are recorded in the audit log as `server-console`.

## Problems and fixes

| Symptom | Cause | Fix |
|---|---|---|
| The browser shows 403 from nginx | Your address isn't the VPN pool, on-prem or SSM forwarding | Connect the VPN, or use SSM port forwarding |
| "Too many requests" (429) at sign-in through SSM port forwarding | Everyone using SSM shares `127.0.0.1` at nginx's limit of 10 sign-in requests per minute | Wait a minute; for a larger team use the VPN + ALB, where each person has their own address |
| Sign-in works but you are sent back to sign-in | The session cookie is `Secure` and you use plain HTTP | Use HTTPS (ALB) or `http://localhost` (SSM); or set `NT_COOKIE_SECURE=false` |
| "GuardDuty sync failing" on the dashboard | The role can't reach or call GuardDuty | `sudo niletech check`; check the NAT route and the IAM policy |
| A section says "Permission missing" | The IAM policy lacks that call | Add the action named in the message to `niletech-platform-policy` |
| A section says "isn't set up yet" | The setting is empty or the resource doesn't exist | Fill the setting in `platform.env` or create the resource |
| Incidents stay "Open" although the instance was isolated | The Lambda doesn't write the `Compromised` / `IR-*` tags | Add the tags to the Lambda (see deployment guide, section 1) |
| Rollback says the original groups are unknown | No `IR-OriginalSGs` tag | Restore the groups by hand from the incident timeline |
| Athena query fails with "Table not found" | `docs/athena.sql` wasn't run, or names differ | Run it, or set `NT_ATHENA_*` to your names |
| Service doesn't start after switching to MySQL | Wrong endpoint, secret or security group | `journalctl -u niletech-platform -n 50`; test with `sudo niletech check` |

## First admin lost access

If no admin can sign in: `sudo niletech reset-mfa admin@…` resets the authenticator; for a lost
password, another admin uses **Reset password**. With a single admin, create a second admin early.

## Security incident involving the platform itself

The platform instance is tagged `IR-Exclude=true`, so the playbook notifies instead of isolating it.
If GuardDuty flags it: take an EBS snapshot, stop nginx (`sudo systemctl stop nginx`), review
`journalctl` and the audit log (the database survives), then rebuild from the release zip.

## Upgrades and rollback

See the deployment guide, section 12. To roll back: `sudo systemctl stop niletech-platform`,
swap `/opt/niletech/backend` and `/opt/niletech/frontend` with their `.old` copies, start again.
Database migrations only add tables and columns, so an older version keeps working.
