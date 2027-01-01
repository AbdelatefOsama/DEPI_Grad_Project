"""CIS AWS Foundations Benchmark v3.0 checks evaluated against the live account (read-only calls)."""

import csv
import io
import time
from datetime import timedelta

from ..aws import classify
from ..db import utcnow
from . import findings as gd

CIS_FILTERS = [
    ("SecurityGroupChanges", ["AuthorizeSecurityGroupIngress", "RevokeSecurityGroupIngress"]),
    ("NACLChanges", ["CreateNetworkAcl", "ReplaceNetworkAclEntry"]),
    ("UnauthorizedAPICalls", ["UnauthorizedOperation", "AccessDenied"]),
    ("RootAccountUsage", ["Root"]),
    ("ConsoleLoginWithoutMFA", ["ConsoleLogin", "MFAUsed"]),
    ("CloudTrailChanges", ["StopLogging", "DeleteTrail"]),
]


def _check(cid, section, title, fn, fix):
    try:
        passed, evidence = fn()
        status = "pass" if passed else "fail"
    except Exception as error:  # noqa: BLE001 - a check that can't run is reported, not hidden
        err = classify(error)
        status, evidence = "error", f"Could not check: {err.message}"
    return {"id": cid, "section": section, "title": title, "status": status, "evidence": evidence, "fix": fix}


def credential_report(aws):
    def load():
        iam = aws.client("iam")
        for _ in range(10):
            if iam.generate_credential_report().get("State") == "COMPLETE":
                break
            time.sleep(1)
        content = iam.get_credential_report()["Content"].decode("utf-8")
        return list(csv.DictReader(io.StringIO(content)))
    return aws.cached("iam:credreport", 900, load)


def run(aws):
    return aws.cached("compliance", 300, lambda: _run(aws))


def _run(aws):
    iam = aws.client("iam")
    ec2 = aws.client("ec2")
    checks = []
    add = lambda *a: checks.append(_check(*a))  # noqa: E731

    def root_keys():
        n = iam.get_account_summary()["SummaryMap"].get("AccountAccessKeysPresent", 0)
        return n == 0, f"{n} root access key(s)"

    def root_mfa():
        on = iam.get_account_summary()["SummaryMap"].get("AccountMFAEnabled", 0) == 1
        return on, "MFA is assigned to the root user" if on else "The root user has no MFA device"

    def password_policy():
        try:
            policy = iam.get_account_password_policy()["PasswordPolicy"]
        except iam.exceptions.NoSuchEntityException:
            return False, "No account password policy is set"
        n = policy.get("MinimumPasswordLength", 0)
        return n >= 14, f"Minimum length {n}"

    def users_mfa():
        rows = [r for r in credential_report(aws) if r["user"] != "<root_account>" and r.get("password_enabled") == "true"]
        missing = [r["user"] for r in rows if r.get("mfa_active") != "true"]
        return not missing, (f"Without MFA: {', '.join(missing)}" if missing else f"{len(rows)} of {len(rows)} console users have MFA")

    def key_rotation():
        limit = utcnow() - timedelta(days=90)
        old = []
        for r in credential_report(aws):
            for n in ("1", "2"):
                if r.get(f"access_key_{n}_active") == "true":
                    rotated = gd.parse_time(r.get(f"access_key_{n}_last_rotated"))
                    if rotated and rotated < limit:
                        old.append(f"{r['user']} ({(utcnow() - rotated).days} days)")
        return not old, ("Older than 90 days: " + ", ".join(old)) if old else "All active access keys are under 90 days old"

    def s3_public_block():
        cfg = aws.client("s3control").get_public_access_block(AccountId=aws.account_id())["PublicAccessBlockConfiguration"]
        on = all(cfg.get(k) for k in ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets"))
        return on, "All four account-level settings are on" if on else "Not all four settings are on"

    def ebs_default():
        on = ec2.get_ebs_encryption_by_default()["EbsEncryptionByDefault"]
        return on, "On" if on else "Off"

    def rds_encrypted():
        dbs = aws.client("rds").describe_db_instances()["DBInstances"]
        bad = [d["DBInstanceIdentifier"] for d in dbs if not d.get("StorageEncrypted")]
        return not bad, (f"Not encrypted: {', '.join(bad)}" if bad else f"{len(dbs)} instance(s) encrypted" if dbs else "No RDS instances yet")

    def rds_private():
        dbs = aws.client("rds").describe_db_instances()["DBInstances"]
        bad = [d["DBInstanceIdentifier"] for d in dbs if d.get("PubliclyAccessible")]
        return not bad, (f"Public: {', '.join(bad)}" if bad else f"{len(dbs)} instance(s) private" if dbs else "No RDS instances yet")

    trails_cache = {}

    def trails():
        if "t" not in trails_cache:
            trails_cache["t"] = aws.client("cloudtrail").describe_trails().get("trailList", [])
        return trails_cache["t"]

    def trail_multi():
        multi = [t["Name"] for t in trails() if t.get("IsMultiRegionTrail")
                 and aws.client("cloudtrail").get_trail_status(Name=t["TrailARN"]).get("IsLogging")]
        return bool(multi), (f"Logging in all regions: {', '.join(multi)}" if multi else "No multi-region trail is logging")

    def trail_validation():
        bad = [t["Name"] for t in trails() if not t.get("LogFileValidationEnabled")]
        return bool(trails()) and not bad, ("Off on: " + ", ".join(bad)) if bad else (f"On for {len(trails())} trail(s)" if trails() else "No trails")

    def trail_bucket_private():
        s3 = aws.client("s3")
        public = []
        for t in trails():
            bucket = t.get("S3BucketName")
            try:
                status = s3.get_bucket_policy_status(Bucket=bucket)["PolicyStatus"]
                if status.get("IsPublic"):
                    public.append(bucket)
            except Exception as error:  # noqa: BLE001
                if "NoSuchBucketPolicy" not in str(error):
                    raise
        return bool(trails()) and not public, ("Public: " + ", ".join(public)) if public else "Trail buckets are not public"

    def trail_kms():
        bad = [t["Name"] for t in trails() if not t.get("KmsKeyId")]
        return bool(trails()) and not bad, ("Encrypted with SSE-S3 only: " + ", ".join(bad)) if bad else "Encrypted with a KMS key"

    def flow_logs():
        vpcs = [v["VpcId"] for v in ec2.describe_vpcs()["Vpcs"]]
        active = {f["ResourceId"] for f in ec2.describe_flow_logs()["FlowLogs"] if f.get("FlowLogStatus") == "ACTIVE"}
        missing = [v for v in vpcs if v not in active]
        return not missing, (f"Missing: {', '.join(missing)}" if missing else f"{len(vpcs)} of {len(vpcs)} VPCs")

    def cis_alarms():
        groups = [t.get("CloudWatchLogsLogGroupArn") for t in trails() if t.get("CloudWatchLogsLogGroupArn")]
        if not groups:
            return False, "No trail sends events to CloudWatch Logs, so no metric filters can match"
        group = groups[0].split(":log-group:")[1].split(":")[0]
        filters = aws.client("logs").describe_metric_filters(logGroupName=group).get("metricFilters", [])
        metric_alarms = aws.paginate("cloudwatch", "describe_alarms", "MetricAlarms")
        alarmed = {(a.get("Namespace"), a.get("MetricName")) for a in metric_alarms if a.get("AlarmActions")}
        missing = []
        for name, words in CIS_FILTERS:
            ok = False
            for f in filters:
                if all(w in f.get("filterPattern", "") for w in words):
                    if any((t.get("metricNamespace"), t.get("metricName")) in alarmed for t in f.get("metricTransformations", [])):
                        ok = True
            if not ok:
                missing.append(name)
        return not missing, (f"Missing or without an alarm action: {', '.join(missing)}" if missing else f"All {len(CIS_FILTERS)} filters have alarms with actions")

    def guardduty_on():
        if aws.config.uses_detector:
            return gd.detector_status(aws)
        det = aws.client("guardduty").get_detector(DetectorId=gd.detector_id(aws))
        return det.get("Status") == "ENABLED", f"Detector status {det.get('Status')}"

    def no_admin_ports():
        bad = []
        for g in aws.paginate("ec2", "describe_security_groups", "SecurityGroups"):
            for p in g.get("IpPermissions", []):
                opens = any(r.get("CidrIp") == "0.0.0.0/0" for r in p.get("IpRanges", [])) or any(r.get("CidrIpv6") == "::/0" for r in p.get("Ipv6Ranges", []))
                if not opens:
                    continue
                if p.get("IpProtocol") == "-1" or any(p.get("FromPort", 0) <= port <= p.get("ToPort", 65535) for port in (22, 3389)):
                    bad.append(f"{g['GroupName']} ({g['GroupId']})")
                    break
        return not bad, (f"Open: {', '.join(bad)}" if bad else "No group allows SSH or RDP from the internet")

    def default_sg():
        bad = [f"{g['GroupId']} in {g['VpcId']}" for g in aws.paginate("ec2", "describe_security_groups", "SecurityGroups",
                                                                     Filters=[{"Name": "group-name", "Values": ["default"]}])
               if g.get("IpPermissions") or g.get("IpPermissionsEgress")]
        return not bad, (f"Has rules: {', '.join(bad)}" if bad else "Every default group is empty")

    def imdsv2():
        bad = []
        for res in aws.paginate("ec2", "describe_instances", "Reservations", Filters=[{"Name": "instance-state-name", "Values": ["running", "stopped"]}]):
            for i in res["Instances"]:
                if (i.get("MetadataOptions") or {}).get("HttpTokens") != "required":
                    bad.append(i["InstanceId"])
        return not bad, (f"IMDSv1 allowed on: {', '.join(bad)}" if bad else "Every instance requires IMDSv2")

    add("1.4", "Identity and access", "No access keys exist for the root user", root_keys, "Delete the root access keys (IAM → Security credentials).")
    add("1.5", "Identity and access", "MFA is enabled for the root user", root_mfa, "Assign an MFA device to the root user.")
    add("1.8", "Identity and access", "Password policy requires at least 14 characters", password_policy, "Set the password policy minimum length to 14.")
    add("1.10", "Identity and access", "MFA is enabled for every IAM user with a console password", users_mfa, "Enable MFA for each listed user.")
    add("1.14", "Identity and access", "Access keys are rotated every 90 days or less", key_rotation, "Create a new key, switch to it, then deactivate and delete the old key.")
    add("2.1.4", "Storage", "S3 Block Public Access is on for the account", s3_public_block, "Turn on all four account-level Block Public Access settings.")
    add("2.2.1", "Storage", "EBS default encryption is enabled", ebs_default, "Enable EBS encryption by default in EC2 → Settings.")
    add("2.3.1", "Storage", "RDS storage is encrypted", rds_encrypted, "Restore the database from an encrypted snapshot.")
    add("2.3.3", "Storage", "RDS instances are not publicly accessible", rds_private, "Set PubliclyAccessible to false.")
    add("3.1", "Logging", "CloudTrail is enabled in all regions", trail_multi, "Make the trail multi-region and make sure it is logging.")
    add("3.2", "Logging", "CloudTrail log file validation is enabled", trail_validation, "Enable log file validation on the trail.")
    add("3.3", "Logging", "The CloudTrail S3 bucket is not public", trail_bucket_private, "Remove public access from the bucket policy.")
    add("3.5", "Logging", "CloudTrail logs are encrypted with a KMS key", trail_kms, "Create a KMS key with a CloudTrail key policy and set it on the trail.")
    add("3.7", "Logging", "VPC Flow Logs are enabled in every VPC", flow_logs, "Create a flow log for each listed VPC.")
    add("4.x", "Monitoring", "CloudTrail metric filters and alarms exist for the CIS events", cis_alarms, "Create the missing metric filters on the trail's log group and alarms with an SNS action.")
    if aws.config.uses_detector:
        add("4.16", "Monitoring", "Threat detection is active (NileTech threat detector, used where GuardDuty is unavailable)", guardduty_on,
            "Deploy the threat-detector function and associate Route 53 Resolver query logging with every VPC.")
    else:
        add("4.16", "Monitoring", "Amazon GuardDuty is enabled", guardduty_on, "Enable GuardDuty in this region.")
    add("5.2", "Networking", "No security group allows SSH or RDP from the internet", no_admin_ports, "Remove 0.0.0.0/0 rules on 22/3389; use Session Manager.")
    add("5.4", "Networking", "The default security group of every VPC restricts all traffic", default_sg, "Delete all rules from each default security group.")
    add("5.6", "Networking", "EC2 instances require IMDSv2", imdsv2, "Set HttpTokens to required on the instances and the launch template.")
    return {"checked_at": utcnow(), "checks": checks}


def summary(result):
    checks = result["checks"]
    passed = len([c for c in checks if c["status"] == "pass"])
    failed = len([c for c in checks if c["status"] == "fail"])
    errors = len(checks) - passed - failed
    scored = passed + failed
    return {"pass": passed, "fail": failed, "error": errors, "total": len(checks),
            "score": round(passed / scored * 100) if scored else None}
