"""Configuration, read from environment variables.

systemd loads /etc/niletech/platform.env into the environment (see deploy/platform.env.example).
Every AWS resource name has a default that matches the project design, so only the values
that differ in your account need to be set.
"""

import os
from dataclasses import dataclass, field


def _bool(value, default=False):
    if value is None or value == "":
        return default
    return str(value).strip().lower() in ("1", "true", "yes", "on")


def _int(value, default):
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def load_env_file(path):
    """Read KEY=VALUE lines into os.environ without overriding variables already set."""
    if not path or not os.path.isfile(path):
        return
    with open(path, encoding="utf-8") as handle:
        for raw in handle:
            line = raw.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, value = line.split("=", 1)
            value = value.strip().strip('"').strip("'")
            os.environ.setdefault(key.strip(), value)


@dataclass
class Config:
    # Service
    listen_host: str = "127.0.0.1"
    listen_port: int = 8080
    static_dir: str = ""  # only for local development; nginx serves the front end in production
    cookie_secure: bool = True
    session_hours: int = 12
    data_dir: str = "/var/lib/niletech"

    # Database: "sqlite" until the RDS instance exists, then "mysql"
    db_engine: str = "sqlite"
    sqlite_path: str = "/var/lib/niletech/platform.db"
    db_host: str = ""
    db_port: int = 3306
    db_name: str = "cloud_security_monitoring"
    db_user: str = ""
    db_password: str = ""
    db_secret_arn: str = ""  # RDS-managed secret in Secrets Manager (preferred over a password)
    db_ca_bundle: str = "/etc/niletech/rds-global-bundle.pem"
    db_tls: bool = True  # TLS with certificate and host-name checks; only a local test database may turn it off

    # AWS
    region: str = "eu-north-1"
    # Where threat findings come from: "guardduty" (Amazon GuardDuty) or "detector" (the NileTech threat-detector
    # Lambda, for accounts where GuardDuty is not available). Both use the GuardDuty finding format.
    findings_source: str = "guardduty"
    findings_table: str = "niletech-findings"
    detector_function: str = "threat-detector"
    guardduty_detector_id: str = ""  # found automatically when empty
    event_rule: str = "guardduty-high-ec2"
    event_bus: str = "default"
    isolate_function: str = "isolate-instance"
    dlq_name: str = "isolate-instance-dlq"
    sns_topic_arn: str = ""
    waf_web_acl_name: str = ""
    waf_web_acl_id: str = ""
    waf_scope: str = "CLOUDFRONT"
    cloudfront_distribution_id: str = ""
    athena_workgroup: str = "primary"
    athena_database: str = ""
    athena_output: str = ""
    athena_flow_table: str = "vpc_flow_logs"
    athena_trail_table: str = "cloudtrail_logs"
    drill_tag: str = "IR-Drill"
    sync_interval: int = 60
    sync_enabled: bool = True
    # SSM parameter with the user list kept in Terraform (platform_users); empty = accounts are managed only in the platform
    user_roster_parameter: str = ""

    extra: dict = field(default_factory=dict)

    @property
    def uses_detector(self):
        return self.findings_source == "detector"

    @property
    def detection(self):
        """How the user interface names the source of findings."""
        if self.uses_detector:
            return {"source": "detector", "name": "NileTech threat detector", "short": "Threat detector"}
        return {"source": "guardduty", "name": "Amazon GuardDuty", "short": "GuardDuty"}

    @property
    def waf_region(self):
        # CloudFront web ACLs and their metrics live in us-east-1.
        return "us-east-1" if self.waf_scope.upper() == "CLOUDFRONT" else self.region

    @classmethod
    def from_env(cls):
        load_env_file(os.environ.get("NT_ENV_FILE", "/etc/niletech/platform.env"))
        env = os.environ.get
        return cls(
            listen_host=env("NT_LISTEN_HOST", "127.0.0.1"),
            listen_port=_int(env("NT_LISTEN_PORT"), 8080),
            static_dir=env("NT_STATIC_DIR", ""),
            cookie_secure=_bool(env("NT_COOKIE_SECURE"), True),
            session_hours=max(1, min(24, _int(env("NT_SESSION_HOURS"), 12))),
            data_dir=env("NT_DATA_DIR", "/var/lib/niletech"),
            db_engine=env("NT_DB_ENGINE", "sqlite").lower(),
            sqlite_path=env("NT_SQLITE_PATH", "/var/lib/niletech/platform.db"),
            db_host=env("NT_DB_HOST", ""),
            db_port=_int(env("NT_DB_PORT"), 3306),
            db_name=env("NT_DB_NAME", "cloud_security_monitoring"),
            db_user=env("NT_DB_USER", ""),
            db_password=env("NT_DB_PASSWORD", ""),
            db_secret_arn=env("NT_DB_SECRET_ARN", ""),
            db_ca_bundle=env("NT_DB_CA_BUNDLE", "/etc/niletech/rds-global-bundle.pem"),
            db_tls=_bool(env("NT_DB_TLS"), True),
            region=env("NT_AWS_REGION", env("AWS_REGION", "eu-north-1")),
            findings_source=env("NT_FINDINGS_SOURCE", "guardduty").strip().lower(),
            findings_table=env("NT_FINDINGS_TABLE", "niletech-findings"),
            detector_function=env("NT_DETECTOR_FUNCTION", "threat-detector"),
            guardduty_detector_id=env("NT_GUARDDUTY_DETECTOR_ID", ""),
            event_rule=env("NT_EVENT_RULE", "guardduty-high-ec2"),
            event_bus=env("NT_EVENT_BUS", "default"),
            isolate_function=env("NT_ISOLATE_FUNCTION", "isolate-instance"),
            dlq_name=env("NT_DLQ_NAME", "isolate-instance-dlq"),
            sns_topic_arn=env("NT_SNS_TOPIC_ARN", ""),
            waf_web_acl_name=env("NT_WAF_WEB_ACL_NAME", ""),
            waf_web_acl_id=env("NT_WAF_WEB_ACL_ID", ""),
            waf_scope=env("NT_WAF_SCOPE", "CLOUDFRONT").upper(),
            cloudfront_distribution_id=env("NT_CLOUDFRONT_DISTRIBUTION_ID", ""),
            athena_workgroup=env("NT_ATHENA_WORKGROUP", "primary"),
            athena_database=env("NT_ATHENA_DATABASE", ""),
            athena_output=env("NT_ATHENA_OUTPUT", ""),
            athena_flow_table=env("NT_ATHENA_FLOW_TABLE", "vpc_flow_logs"),
            athena_trail_table=env("NT_ATHENA_TRAIL_TABLE", "cloudtrail_logs"),
            drill_tag=env("NT_DRILL_TAG", "IR-Drill"),
            sync_interval=max(30, _int(env("NT_SYNC_INTERVAL"), 60)),
            sync_enabled=_bool(env("NT_SYNC_ENABLED"), True),
            user_roster_parameter=env("NT_USER_ROSTER_PARAMETER", "").strip(),
        )

    def problems(self):
        """Configuration mistakes that stop the service from starting."""
        issues = []
        if self.db_engine not in ("sqlite", "mysql"):
            issues.append("NT_DB_ENGINE must be sqlite or mysql")
        if self.db_engine == "mysql":
            if not self.db_host:
                issues.append("NT_DB_HOST is required when NT_DB_ENGINE=mysql")
            if not (self.db_secret_arn or (self.db_user and self.db_password)):
                issues.append("Set NT_DB_SECRET_ARN, or NT_DB_USER and NT_DB_PASSWORD")
            if self.db_tls and not os.path.isfile(self.db_ca_bundle):
                issues.append(f"TLS to the database needs the RDS CA bundle at {self.db_ca_bundle} (NT_DB_CA_BUNDLE). "
                              "Download it from https://truststore.pki.rds.amazonaws.com/global/global-bundle.pem")
            if not self.db_tls and self.db_host not in ("127.0.0.1", "localhost", "::1"):
                issues.append("NT_DB_TLS=false is only allowed for a database on this machine")
        if self.findings_source not in ("guardduty", "detector"):
            issues.append("NT_FINDINGS_SOURCE must be guardduty or detector")
        if self.waf_scope not in ("CLOUDFRONT", "REGIONAL"):
            issues.append("NT_WAF_SCOPE must be CLOUDFRONT or REGIONAL")
        return issues
