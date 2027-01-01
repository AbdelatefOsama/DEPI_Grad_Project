# Development

## Run locally without an AWS account

`backend/tests/dev_server.py` starts the platform against an emulated AWS account (moto) that
contains the NileTech architecture: four VPCs, security groups, instances (one isolated by the
playbook, one excluded, one drill instance), GuardDuty findings, the response rule, Lambda, DLQ,
SNS topic, CIS alarms, CloudTrail, WAF with 24 hours of metrics, and CloudFront.

```bash
cd backend
pip install -r requirements-dev.txt
python3 tests/dev_server.py 8099          # prints the data folder; the setup token is in it
# open http://localhost:8099 and create the first admin with the token
```

The emulator is for development only. Nothing from it ships in the release.

## Tests

```bash
cd backend
python3 -m unittest discover -s tests -v          # SQLite
NT_TEST_MYSQL_HOST=127.0.0.1 NT_TEST_MYSQL_PASSWORD=... python3 -m unittest discover -s tests   # MySQL / MariaDB
python3 -m pyflakes niletech tests
cd ../frontend && for f in $(find assets/js -name '*.js'); do node --experimental-default-type=module --check "$f"; done
```

The suite covers first-run setup, sign-in, password policy, MFA enrolment, code replay, lockout,
CSRF, every role's pages, 403 + audit rows, incident creation from GuardDuty, containment tracking
from tags and snapshots, status rules, rollback against EC2, drills, settings written to
EventBridge and SNS, Athena parameter validation, compliance checks and CSV formula escaping.

## Layout

```
backend/
  niletech/            service package (stdlib HTTP server, boto3, SQLite/MySQL)
    services/          one module per AWS area
  migrations/          mysql/ and sqlite/ — 001 is the project ERD, 002 adds the platform tables
  tests/               unit and API tests, moto harness, dev server
frontend/              static ES modules, no build step
deploy/                install.sh, systemd unit, nginx site, IAM policy, env template, user data
docs/                  deployment, configuration, user guide, operations, security, API, Athena DDL
scripts/build_release.py
```

## Conventions

- Every page section that calls AWS goes through `aws.section()` so a missing resource or
  permission becomes a message on that section, never a broken page.
- Every route declares its access (`auth`, `page`, `action`); the front end hides what a role
  can't use, the server refuses it.
- Anything that changes state writes an audit row.
- The front end never builds HTML from strings: use the `html` template from `lib/dom.js`.
- No inline scripts or styles (the CSP forbids them).

## Release

```bash
python3 scripts/build_release.py      # dist/niletech-security-platform-<version>.zip + .sha256
```
Bump `backend/niletech/__init__.py` and `CHANGELOG.md` first.
