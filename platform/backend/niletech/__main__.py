"""Command line.

  python3 -m niletech serve            run the service (systemd uses this)
  python3 -m niletech migrate          create or upgrade the database tables
  python3 -m niletech check            check the configuration, the database and each AWS integration
  python3 -m niletech copy-to-mysql    copy all data from the SQLite file into RDS (after creating RDS)
  python3 -m niletech backup           consistent copy of the SQLite database (the daily timer runs this)
  python3 -m niletech unlock EMAIL     unlock an account (break-glass)
  python3 -m niletech reset-mfa EMAIL  force a new authenticator for an account (break-glass, e.g. lost phone of the only admin)
  python3 -m niletech sync-users       apply the Terraform user list now and show the temporary passwords still unused
  python3 -m niletech provision-app-db DATABASE USER
                                       create an application database on the RDS instance and a user that may sign in
                                       only with IAM database authentication (used for the NileTech Store)
"""

import logging
import os
import signal
import sys

# Vendored dependencies (boto3, PyMySQL) ship in backend/vendor in the release package.
VENDOR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "vendor")
if os.path.isdir(VENDOR):
    sys.path.insert(0, VENDOR)

from .config import Config  # noqa: E402


def _logging():
    logging.basicConfig(level=os.environ.get("NT_LOG_LEVEL", "INFO").upper(),
                        format="%(asctime)s %(levelname)s %(name)s %(message)s")


def serve():
    from .app import SyncThread, create_app
    from .server import serve as make_server

    app, ctx = create_app()
    sync = SyncThread(ctx)
    if ctx.config.sync_enabled:
        sync.start()
    server = make_server(app)

    def stop(*_):
        sync.stop_event.set()
        server.shutdown()

    signal.signal(signal.SIGTERM, lambda *_: __import__("threading").Thread(target=stop).start())
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        stop()


def migrate():
    from .db import Database

    config = Config.from_env()
    applied = Database(config).migrate()
    print("Database is up to date." if not applied else f"Applied {len(applied)} migration(s).")


def check():
    from .app import Context
    from .aws import section
    from .services import edge, monitoring, network, response_config
    from .services import findings as gd

    config = Config.from_env()
    problems = config.problems()
    for p in problems:
        print(f"[FAIL] config: {p}")
    ctx = Context(config)
    try:
        ctx.db.migrate(lambda m: None)
        print(f"[ OK ] database ({ctx.db.engine})")
    except Exception as error:  # noqa: BLE001
        print(f"[FAIL] database: {error}")
    checks = [
        ("AWS identity", lambda: ctx.aws.account_id()),
        ("Threat detector" if config.uses_detector else "GuardDuty detector",
         (lambda: gd.detector_status(ctx.aws)[1]) if config.uses_detector else (lambda: gd.detector_id(ctx.aws))),
        *([("Findings table", lambda: ctx.aws.client("dynamodb").describe_table(TableName=config.findings_table)["Table"]["TableStatus"])]
          if config.uses_detector else []),
        ("EventBridge rule", lambda: response_config.rule_info(ctx.aws)["state"]),
        ("isolate-instance Lambda", lambda: monitoring.lambda_info(ctx.aws)["runtime"]),
        ("Dead-letter queue", lambda: monitoring.dlq(ctx.aws)["messages"]),
        ("SNS alert topic", lambda: len(response_config.recipients(ctx.aws))),
        ("CloudWatch alarms", lambda: len(monitoring.alarms(ctx.aws))),
        ("VPCs", lambda: len(network.overview(ctx.aws)["vpcs"])),
        ("WAF web ACL", lambda: edge.web_acl(ctx.aws)["name"]),
        ("CloudFront", lambda: edge.cloudfront(ctx.aws)["domain"]),
        ("Athena", lambda: _athena(ctx)),
        *([("User list", lambda: _roster_summary(ctx))] if config.user_roster_parameter else []),
    ]
    for name, fn in checks:
        result = section(fn)
        if result["ok"]:
            print(f"[ OK ] {name}: {result['data']}")
        else:
            print(f"[{'SKIP' if result['kind'] == 'not_configured' else 'FAIL'}] {name}: {result['message']}")
    sys.exit(1 if problems else 0)


def _roster_summary(ctx):
    report = ctx.roster.sync()
    pending = len(ctx.roster.pending_passwords())
    text = f"{report['count']} account(s) from {ctx.roster.parameter}"
    if pending:
        text += f" · {pending} not signed in yet (sudo niletech sync-users)"
    if report["problems"]:
        text += " · " + " ".join(report["problems"])
    return text


def sync_users():
    from .app import Context

    config = Config.from_env()
    if not config.user_roster_parameter:
        sys.exit("No user list configured (NT_USER_ROSTER_PARAMETER). Add accounts on the Users page instead.")
    ctx = Context(config)
    ctx.db.migrate(lambda m: None)
    try:
        report = ctx.roster.sync()
    except Exception as error:  # noqa: BLE001
        from .aws import classify
        sys.exit(f"Could not read {config.user_roster_parameter}: {classify(error).message}")
    print(f"User list {config.user_roster_parameter}: {report['count']} account(s).")
    for email in report["created"]:
        print(f"  created  {email}")
    for email, detail in report["updated"]:
        print(f"  updated  {email}: {detail}")
    for email, reason in report["skipped"]:
        print(f"  skipped  {email}: {reason}")
    for problem in report["problems"]:
        print(f"  problem  {problem}")
    pending = ctx.roster.pending_passwords()
    if pending:
        print("\nTemporary passwords (each must be changed at the first sign-in, then an authenticator is registered).")
        print("Give each one to its owner in person or over a trusted channel:")
        width = max(len(e) for e, _, _ in pending)
        for email, temp, created in pending:
            print(f"  {email.ljust(width)}  {temp}   (created {created} UTC)")
    else:
        print("Every listed account has signed in and chosen its own password.")


def _athena(ctx):
    from .aws import NotConfigured

    if not ctx.config.athena_database:
        raise NotConfigured("NT_ATHENA_DATABASE is not set")
    ctx.aws.client("athena").get_work_group(WorkGroup=ctx.config.athena_workgroup)
    return f"{ctx.config.athena_database} in workgroup {ctx.config.athena_workgroup}"


def copy_to_mysql():
    """Copy every table from the SQLite file to the RDS database configured with NT_DB_* (engine mysql)."""
    from .db import Database

    target_cfg = Config.from_env()
    if target_cfg.db_engine != "mysql":
        sys.exit("Set NT_DB_ENGINE=mysql and the NT_DB_* settings for RDS first (the SQLite path stays in NT_SQLITE_PATH).")
    source_cfg = Config.from_env()
    source_cfg.db_engine = "sqlite"
    source, target = Database(source_cfg), Database(target_cfg)
    target.migrate()
    order = ["AWS_RESOURCE", "THREAT_FINDING", "INCIDENT", "RESPONSE_ACTION", "EBS_SNAPSHOT", "PLATFORM_USER",
             "AUDIT_LOG", "PLATFORM_SETTING", "INCIDENT_NOTE", "INCIDENT_RUNBOOK"]
    for table in order:
        if target.scalar(f"SELECT COUNT(*) AS n FROM {table}"):
            sys.exit(f"{table} already has rows in RDS. Copy only into an empty database.")
    for table in order:
        rows = source.query(f"SELECT * FROM {table}")
        with target.transaction():
            for row in rows:
                target.insert(table, row)
        print(f"{table}: {len(rows)} rows")
    print("Done. Restart the service: sudo systemctl restart niletech-platform")


BACKUP_KEEP = 14


def backup():
    """Online, consistent SQLite backup to <data dir>/backups, mode 0600, keeping the newest 14."""
    import glob
    import sqlite3
    import time

    config = Config.from_env()
    if config.db_engine != "sqlite":
        print("The database is RDS: use RDS automated backups and snapshots (see docs/operations.md).")
        return
    folder = os.path.join(config.data_dir, "backups")
    os.makedirs(folder, mode=0o700, exist_ok=True)
    target = os.path.join(folder, time.strftime("platform-%Y%m%d-%H%M%S.db", time.gmtime()))
    fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    os.close(fd)
    source = sqlite3.connect(config.sqlite_path)
    dest = sqlite3.connect(target)
    try:
        source.backup(dest)
        ok = dest.execute("PRAGMA integrity_check").fetchone()[0]
    finally:
        dest.close()
        source.close()
    if ok != "ok":
        os.remove(target)
        sys.exit(f"Backup failed the integrity check: {ok}")
    for old in sorted(glob.glob(os.path.join(folder, "platform-*.db")))[:-BACKUP_KEEP]:
        os.remove(old)
    print(f"Backup written to {target}")


def _account(email, values, message):
    from .app import Context
    from .db import utcnow

    ctx = Context(Config.from_env())
    user = ctx.db.one("SELECT user_id FROM PLATFORM_USER WHERE email = ?", (email.strip().lower(),))
    if not user:
        sys.exit("No user with that e-mail.")
    ctx.db.update("PLATFORM_USER", {**values, "updated_at": utcnow()}, "user_id = ?", (user["user_id"],))
    ctx.db.execute("DELETE FROM USER_SESSION WHERE user_id = ?", (user["user_id"],))
    ctx.audit.record("server-console", "user_change", email, detail=message)
    print(message)


APP_DB_PRIVILEGES = "SELECT, INSERT, UPDATE, DELETE, CREATE, ALTER, INDEX, REFERENCES"


def app_db_statements(database, user):
    """SQL that gives `user` the application privileges on `database` only, signing in with IAM tokens over TLS."""
    import re

    for value in (database, user):
        if not re.fullmatch(r"[a-z][a-z0-9_]{0,31}", value):
            raise ValueError(f"Invalid name: {value!r} (lower-case letters, digits and _ only)")
    return [
        f"CREATE DATABASE IF NOT EXISTS `{database}` CHARACTER SET utf8mb4",
        f"CREATE USER IF NOT EXISTS '{user}'@'%' IDENTIFIED WITH AWSAuthenticationPlugin AS 'RDS' REQUIRE SSL",
        f"GRANT {APP_DB_PRIVILEGES} ON `{database}`.* TO '{user}'@'%'",
    ]


def provision_app_db(database, user):
    from .app import Context

    try:
        statements = app_db_statements(database, user)
    except ValueError as error:
        sys.exit(str(error))
    config = Config.from_env()
    if config.db_engine != "mysql":
        sys.exit("The platform database is not MySQL (RDS); nothing to provision.")
    ctx = Context(config)
    for statement in statements:
        ctx.db.execute(statement)
    ctx.audit.record("server-console", "settings_change", f"{database}/{user}",
                     detail=f"Application database {database} with IAM-authenticated user {user} ({APP_DB_PRIVILEGES})")
    print(f"Database {database} ready; user {user} signs in with IAM database authentication only.")


def main(argv):
    _logging()
    command = argv[1] if len(argv) > 1 else "serve"
    if command == "serve":
        serve()
    elif command == "migrate":
        migrate()
    elif command == "check":
        check()
    elif command == "copy-to-mysql":
        copy_to_mysql()
    elif command == "backup":
        backup()
    elif command == "sync-users":
        sync_users()
    elif command == "provision-app-db" and len(argv) == 4:
        provision_app_db(argv[2], argv[3])
    elif command == "unlock" and len(argv) == 3:
        _account(argv[2], {"failed_attempts": 0, "locked_until": None}, f"Unlocked {argv[2]}.")
    elif command == "reset-mfa" and len(argv) == 3:
        _account(argv[2], {"mfa_secret": None, "mfa_enrolled": 0, "last_totp_step": 0},
                 f"MFA reset for {argv[2]}. They register a new authenticator at the next sign-in.")
    else:
        print(__doc__)
        sys.exit(2)


if __name__ == "__main__":
    main(sys.argv)
