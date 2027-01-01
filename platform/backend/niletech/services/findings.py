"""Threat findings, stored in THREAT_FINDING by the background sync.

Two sources share the Amazon GuardDuty finding format:
  * guardduty - Amazon GuardDuty (ListFindings / GetFindings / ArchiveFindings);
  * detector  - the NileTech threat-detector Lambda, for accounts where GuardDuty is not available. It writes
                findings to a DynamoDB table: Id (key), UpdatedAt (ISO 8601), Archived (bool), Finding (JSON).
"""

import json
from datetime import datetime, timedelta

from ..aws import NotConfigured, tags_of
from ..db import from_json, utcnow

EPOCH = datetime(1970, 1, 1)
FIRST_SYNC_DAYS = 30
OVERLAP = timedelta(minutes=5)

RESOURCE_TYPES = {"Instance": "ec2", "AccessKey": "iam_access_key", "S3Bucket": "s3", "EKSCluster": "eks",
                  "RDSDBInstance": "rds", "Lambda": "lambda", "ECSCluster": "ecs", "Container": "container"}


def parse_time(value):
    if not value:
        return None
    if isinstance(value, datetime):
        return value.replace(tzinfo=None)
    text = str(value).replace("Z", "+00:00")
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo:
        parsed = (parsed - parsed.utcoffset()).replace(tzinfo=None)
    return parsed


def detector_id(aws):
    def load():
        if aws.config.guardduty_detector_id:
            return aws.config.guardduty_detector_id
        ids = aws.client("guardduty").list_detectors().get("DetectorIds", [])
        if not ids:
            raise NotConfigured(f"GuardDuty is not enabled in {aws.config.region}.")
        return ids[0]
    return aws.cached("guardduty:detector", 600, load)


def resource_of(finding):
    resource = finding.get("Resource", {}) or {}
    rtype = resource.get("ResourceType", "Other")
    rid = None
    if rtype == "Instance":
        rid = resource.get("InstanceDetails", {}).get("InstanceId")
    elif rtype == "AccessKey":
        rid = resource.get("AccessKeyDetails", {}).get("AccessKeyId") or resource.get("AccessKeyDetails", {}).get("UserName")
    elif rtype == "S3Bucket":
        buckets = resource.get("S3BucketDetails") or [{}]
        rid = buckets[0].get("Name")
    elif rtype == "EKSCluster":
        rid = resource.get("EksClusterDetails", {}).get("Name")
    elif rtype == "RDSDBInstance":
        rid = resource.get("RdsDbInstanceDetails", {}).get("DbInstanceIdentifier")
    elif rtype == "Lambda":
        rid = resource.get("LambdaDetails", {}).get("FunctionName")
    return rtype, (rid or f"{rtype.lower()}:{finding.get('AccountId', '')}")[:64]


def is_sample(finding):
    info = (finding.get("Service", {}) or {}).get("AdditionalInfo", {}) or {}
    value = info.get("Value")
    if isinstance(value, str):
        try:
            if json.loads(value).get("sample") is True:
                return True
        except (ValueError, AttributeError):
            pass
    instance = (finding.get("Resource", {}) or {}).get("InstanceDetails", {}) or {}
    return instance.get("InstanceId") == "i-99999999"


def to_row(finding):
    rtype, rid = resource_of(finding)
    service = finding.get("Service", {}) or {}
    return {
        "finding_id": finding["Id"][:64],
        "resource_id": rid,
        "finding_type": finding.get("Type", "Unknown")[:150],
        "severity": round(max(1.0, min(10.0, float(finding.get("Severity", 1.0)))), 1),
        "status": "archived" if service.get("Archived") else "active",
        "title": (finding.get("Title") or "")[:255],
        "description": finding.get("Description") or "",
        "resource_type": rtype[:50],
        "region": finding.get("Region", "")[:30],
        "first_seen_at": parse_time(service.get("EventFirstSeen")) or parse_time(finding.get("CreatedAt")),
        "last_seen_at": parse_time(service.get("EventLastSeen")) or parse_time(finding.get("UpdatedAt")),
        "event_count": int(service.get("Count") or 1),
        "is_sample": 1 if is_sample(finding) else 0,
        "raw_json": json.dumps(finding, default=str),
        "synced_at": utcnow(),
    }


def ensure_resource(db, finding, row):
    if db.one("SELECT resource_id FROM AWS_RESOURCE WHERE resource_id = ?", (row["resource_id"],)):
        return
    resource = finding.get("Resource", {}) or {}
    name = None
    if row["resource_type"] == "Instance":
        name = tags_of(resource.get("InstanceDetails", {}) or {}).get("Name")
    db.insert("AWS_RESOURCE", {
        "resource_id": row["resource_id"], "subnet_id": None,
        "resource_type": RESOURCE_TYPES.get(row["resource_type"], "other"),
        "name": (name or row["resource_id"])[:150], "status": "running",
    })


def upsert(db, finding):
    row = to_row(finding)
    with db.transaction():
        ensure_resource(db, finding, row)
        exists = db.one("SELECT finding_id, status FROM THREAT_FINDING WHERE finding_id = ?", (row["finding_id"],))
        if exists:
            values = {k: v for k, v in row.items() if k not in ("finding_id", "resource_id")}
            db.update("THREAT_FINDING", values, "finding_id = ?", (row["finding_id"],))
        else:
            db.insert("THREAT_FINDING", {**row, "event_id": None})
    return row, not exists


def iso(moment):
    return moment.strftime("%Y-%m-%dT%H:%M:%S.") + f"{moment.microsecond // 1000:03d}Z"


def _detector_fetch(aws, since):
    ddb = aws.client("dynamodb")
    kwargs = {"TableName": aws.config.findings_table, "FilterExpression": "UpdatedAt >= :since",
              "ExpressionAttributeValues": {":since": {"S": iso(since)}}}
    findings = []
    while True:
        page = ddb.scan(**kwargs)
        for item in page.get("Items", []):
            try:
                finding = json.loads(item["Finding"]["S"])
            except (KeyError, ValueError):
                continue
            finding.setdefault("Service", {})["Archived"] = bool((item.get("Archived") or {}).get("BOOL", False))
            findings.append(finding)
        if not page.get("LastEvaluatedKey") or len(findings) >= 5000:
            break
        kwargs["ExclusiveStartKey"] = page["LastEvaluatedKey"]
    return sorted(findings, key=lambda f: f.get("UpdatedAt", ""))


def fetch_updated(aws, since):
    """Findings updated at or after `since` (UTC datetime), in the GuardDuty format."""
    if aws.config.uses_detector:
        return _detector_fetch(aws, since)
    gd = aws.client("guardduty")
    detector = detector_id(aws)
    criteria = {"Criterion": {"updatedAt": {"GreaterThanOrEqual": int((since - EPOCH).total_seconds() * 1000)}}}
    ids = []
    token = None
    while True:
        kwargs = {"DetectorId": detector, "FindingCriteria": criteria, "MaxResults": 50,
                  "SortCriteria": {"AttributeName": "updatedAt", "OrderBy": "ASC"}}
        if token:
            kwargs["NextToken"] = token
        page = gd.list_findings(**kwargs)
        ids.extend(page.get("FindingIds", []))
        token = page.get("NextToken")
        if not token or len(ids) >= 5000:
            break
    findings = []
    for start in range(0, len(ids), 50):
        findings.extend(gd.get_findings(DetectorId=detector, FindingIds=ids[start:start + 50]).get("Findings", []))
    return findings


def set_archived(aws, db, finding_id, archived):
    if aws.config.uses_detector:
        aws.client("dynamodb").update_item(
            TableName=aws.config.findings_table, Key={"Id": {"S": finding_id}},
            UpdateExpression="SET Archived = :a", ConditionExpression="attribute_exists(Id)",
            ExpressionAttributeValues={":a": {"BOOL": bool(archived)}})
        db.update("THREAT_FINDING", {"status": "archived" if archived else "active", "synced_at": utcnow()}, "finding_id = ?", (finding_id,))
        return
    gd = aws.client("guardduty")
    detector = detector_id(aws)
    if archived:
        gd.archive_findings(DetectorId=detector, FindingIds=[finding_id])
    else:
        gd.unarchive_findings(DetectorId=detector, FindingIds=[finding_id])
    db.update("THREAT_FINDING", {"status": "archived" if archived else "active", "synced_at": utcnow()}, "finding_id = ?", (finding_id,))


def finding_detail(row):
    """Shape a THREAT_FINDING row (with its raw GuardDuty JSON) for the API."""
    raw = from_json(row.get("raw_json"), {}) or {}
    service = raw.get("Service", {}) or {}
    action = service.get("Action", {}) or {}
    resource = raw.get("Resource", {}) or {}
    instance = resource.get("InstanceDetails", {}) or {}
    nics = instance.get("NetworkInterfaces") or [{}]
    evidence = {}
    if action.get("DnsRequestAction"):
        evidence["dns_domain"] = action["DnsRequestAction"].get("Domain")
        evidence["dns_protocol"] = action["DnsRequestAction"].get("Protocol")
    if action.get("NetworkConnectionAction"):
        nca = action["NetworkConnectionAction"]
        remote = nca.get("RemoteIpDetails", {}) or {}
        evidence.update({
            "direction": nca.get("ConnectionDirection"), "protocol": nca.get("Protocol"),
            "remote_ip": remote.get("IpAddressV4"), "remote_country": (remote.get("Country") or {}).get("CountryName"),
            "remote_org": (remote.get("Organization") or {}).get("Org"),
            "remote_port": (nca.get("RemotePortDetails") or {}).get("Port"), "local_port": (nca.get("LocalPortDetails") or {}).get("Port"),
            "blocked": nca.get("Blocked"),
        })
    if action.get("PortProbeAction"):
        probes = action["PortProbeAction"].get("PortProbeDetails") or []
        evidence["probed_ports"] = sorted({(p.get("LocalPortDetails") or {}).get("Port") for p in probes if p.get("LocalPortDetails")})
        evidence["probe_sources"] = sorted({(p.get("RemoteIpDetails") or {}).get("IpAddressV4") for p in probes if p.get("RemoteIpDetails")})
    if action.get("AwsApiCallAction"):
        api = action["AwsApiCallAction"]
        evidence.update({"api": api.get("Api"), "service_name": api.get("ServiceName"),
                         "caller_ip": ((api.get("RemoteIpDetails") or {}).get("IpAddressV4"))})
    return {
        "finding_id": row["finding_id"], "finding_type": row["finding_type"], "severity": float(row["severity"]),
        "status": row["status"], "title": row.get("title"), "description": row.get("description"),
        "resource_id": row["resource_id"], "resource_type": row.get("resource_type"), "region": row.get("region"),
        "first_seen_at": row.get("first_seen_at"), "last_seen_at": row.get("last_seen_at"), "count": row.get("event_count"),
        "is_sample": bool(row.get("is_sample")), "created_at": raw.get("CreatedAt"), "updated_at": raw.get("UpdatedAt"),
        "action_type": action.get("ActionType"), "evidence": {k: v for k, v in evidence.items() if v not in (None, [], "")},
        "instance": {
            "instance_id": instance.get("InstanceId"), "type": instance.get("InstanceType"), "image": instance.get("ImageId"),
            "private_ip": nics[0].get("PrivateIpAddress"), "vpc_id": nics[0].get("VpcId"), "subnet_id": nics[0].get("SubnetId"),
            "security_groups": [g.get("GroupName") or g.get("GroupId") for g in nics[0].get("SecurityGroups") or []],
            "name": tags_of(instance).get("Name"),
        } if instance else None,
        "console_url": console_url(row, raw),
    }


def console_url(row, raw):
    region = row.get("region") or "eu-north-1"
    base = f"https://{region}.console.aws.amazon.com"
    if raw.get("ProductName") == "NileTech threat detector" or str(row["finding_id"]).startswith("nt-"):
        function = (raw.get("Service") or {}).get("ServiceName") or "threat-detector"
        return f"{base}/cloudwatch/home?region={region}#logsV2:log-groups/log-group/$252Faws$252Flambda$252F{function}"
    return f"{base}/guardduty/home?region={region}#/findings?search=id%3D{row['finding_id']}"


def detector_status(aws):
    """Health of the NileTech threat detector: (ok, detail)."""
    fn = aws.client("lambda").get_function(FunctionName=aws.config.detector_function)["Configuration"]
    active = fn.get("State", "Active") == "Active"
    # Counted here rather than with a server-side Status filter: in eu-north-1 that filter returned nothing
    # while all four associations were ACTIVE (seen 2026-11-23), so the detector looked unhealthy.
    resolver = aws.client("route53resolver")
    associations, token = [], None
    while True:
        page = resolver.list_resolver_query_log_config_associations(**({"NextToken": token} if token else {}))
        associations += [a for a in page.get("ResolverQueryLogConfigAssociations", []) if a.get("Status") == "ACTIVE"]
        token = page.get("NextToken")
        if not token:
            break
    detail = f"Function {fn['FunctionName']} {fn.get('State', 'Active').lower()} · DNS query logging on {len(associations)} VPC(s)"
    return active and bool(associations), detail
