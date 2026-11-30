"""threat-detector - NileTech threat detection for accounts where Amazon GuardDuty is not available.

AWS accounts created with the new sign-up experience (free-plan "projects") block GuardDuty with an
AWS-managed service control policy. This function covers the project's detection requirements
(FR-28, O5) from sources those accounts do allow, and reports in GuardDuty's own finding format, so the
response playbook (isolate-instance) and the NileTech security platform work unchanged.

Inputs
  * Route 53 Resolver query logs (CloudWatch Logs subscription): DNS look-ups of command-and-control or
    crypto-mining domains, and DNS tunnelling (very long encoded labels).
  * VPC Flow Logs (CloudWatch Logs subscription): connections from our instances to ports used by
    reverse shells, IRC botnets and mining pools; outbound port scans.
  * CloudTrail through EventBridge: API calls made with an EC2 instance's role and refused
    (AccessDenied / UnauthorizedOperation) - a sign of stolen or misused instance credentials.
  * {"niletech": "sample-findings", "types": [...]}: sample findings for drills (marked as samples).

Output, for each finding
  * an item in the DynamoDB table FINDINGS_TABLE: Id, UpdatedAt, Archived, Finding (GuardDuty JSON);
    the same activity on the same instance on the same day updates one finding (Count, EventLastSeen);
  * on first sight, an EventBridge event (source niletech.detector, detail-type "GuardDuty Finding")
    with the finding as detail: the guardduty-high-ec2 rule sends severity >= 7 to isolate-instance.
"""

import base64
import gzip
import hashlib
import ipaddress
import json
import logging
import os
import re
from datetime import datetime, timezone

import boto3
from botocore.exceptions import ClientError

log = logging.getLogger()
log.setLevel(logging.INFO)

ec2 = boto3.client("ec2")
ddb = boto3.client("dynamodb")
events = boto3.client("events")

TABLE = os.environ.get("FINDINGS_TABLE", "niletech-findings")
EVENT_BUS = os.environ.get("EVENT_BUS", "default")
PRODUCT = "NileTech threat detector"
SOURCE = "niletech.detector"

# --- indicators -----------------------------------------------------------------------------------
C2_DOMAINS = {"guarddutyc2activityb.com"}  # GuardDuty's documented test domain, used by the platform's drill
MINING_DOMAINS = {"minexmr.com", "supportxmr.com", "nanopool.org", "minergate.com", "2miners.com", "f2pool.com",
                  "hashvault.pro", "moneroocean.stream", "xmrpool.eu", "nicehash.com", "ethermine.org", "herominers.com"}
C2_DOMAINS |= {d.strip().lower() for d in os.environ.get("EXTRA_C2_DOMAINS", "").split(",") if d.strip()}
BACKDOOR_PORTS = {4444, 4445, 1337, 31337, 6666, 6667, 6697, 12345, 23}
MINING_PORTS = {3333, 5555, 7777, 14444, 14433, 45700}
PORTSCAN_DISTINCT = int(os.environ.get("PORTSCAN_DISTINCT", "25"))
SENSITIVE_API = re.compile(r"^(iam|sts|kms|cloudtrail|guardduty|organizations|config|lambda|secretsmanager):|"
                           r"^ec2:(TerminateInstances|AuthorizeSecurityGroup\w+|ModifyInstanceAttribute|CreateKeyPair|ImportKeyPair|DeleteFlowLogs|RunInstances)$|"
                           r"^s3:(DeleteBucket\w*|PutBucketPolicy|PutBucketAcl|PutBucketPublicAccessBlock)$")
ENCODED_LABEL = re.compile(r"^[a-z0-9]{50,}$")

SAMPLE_TYPES = {
    "Backdoor:EC2/C&CActivity.B!DNS": 8.0,
    "CryptoCurrency:EC2/BitcoinTool.B!DNS": 8.0,
    "Trojan:EC2/DNSDataExfiltration": 8.0,
    "Recon:EC2/Portscan": 5.0,
    "UnauthorizedAccess:EC2/SSHBruteForce": 5.0,
    "UnauthorizedAccess:IAMUser/InstanceCredentialExfiltration.OutsideAWS": 8.0,
}


def now():
    return datetime.now(timezone.utc)


def iso(moment):
    return moment.strftime("%Y-%m-%dT%H:%M:%S.") + f"{moment.microsecond // 1000:03d}Z"


def is_public(ip):
    try:
        return ipaddress.ip_address(ip).is_global
    except ValueError:
        return False


# --- resource context -----------------------------------------------------------------------------
_instances, _enis = {}, {}


def instance_details(instance_id):
    if instance_id in _instances:
        return _instances[instance_id]
    details = {"InstanceId": instance_id}
    try:
        inst = ec2.describe_instances(InstanceIds=[instance_id])["Reservations"][0]["Instances"][0]
        details.update({
            "InstanceType": inst.get("InstanceType"), "ImageId": inst.get("ImageId"),
            "InstanceState": inst.get("State", {}).get("Name"), "Tags": inst.get("Tags", []),
            "NetworkInterfaces": [{
                "NetworkInterfaceId": n.get("NetworkInterfaceId"), "PrivateIpAddress": n.get("PrivateIpAddress"),
                "SubnetId": n.get("SubnetId"), "VpcId": n.get("VpcId"),
                "SecurityGroups": [{"GroupId": g["GroupId"], "GroupName": g.get("GroupName")} for g in n.get("Groups", [])],
            } for n in inst.get("NetworkInterfaces", [])],
        })
    except (ClientError, IndexError, KeyError) as error:
        log.warning(json.dumps({"step": "describe_instance_failed", "instance_id": instance_id, "error": str(error)}))
    _instances[instance_id] = details
    return details


def eni_owner(eni_id):
    """(instance id, private IPs) of a network interface, or (None, ...) if it is not an instance's."""
    if eni_id in _enis:
        return _enis[eni_id]
    owner = (None, set())
    try:
        eni = ec2.describe_network_interfaces(NetworkInterfaceIds=[eni_id])["NetworkInterfaces"][0]
        ips = {a["PrivateIpAddress"] for a in eni.get("PrivateIpAddresses", [])} | {eni.get("PrivateIpAddress")}
        owner = ((eni.get("Attachment") or {}).get("InstanceId"), ips)
    except (ClientError, IndexError, KeyError):
        pass
    _enis[eni_id] = owner
    return owner


# --- findings -------------------------------------------------------------------------------------
def report(ftype, severity, instance_id, title, description, action, account, region, sample=False, seen_at=None):
    """Store one finding (or count a repeat) and announce it on first sight. Returns the finding id."""
    seen = seen_at or now()
    day = seen.strftime("%Y%m%d")
    key = f"{ftype}|{instance_id}|{day}|{'sample' if sample else 'live'}" + (f"|{seen.timestamp()}" if sample else "")
    finding_id = "nt-" + hashlib.sha256(key.encode()).hexdigest()[:29]
    stamp = iso(seen)
    finding = {
        "SchemaVersion": "2.0", "AccountId": account, "Region": region, "Partition": "aws", "Id": finding_id,
        "Arn": f"arn:aws:lambda:{region}:{account}:function:threat-detector#{finding_id}",
        "Type": ftype, "Severity": severity, "Title": title, "Description": description,
        "CreatedAt": stamp, "UpdatedAt": stamp, "ProductName": PRODUCT,
        "Resource": {"ResourceType": "Instance", "InstanceDetails": instance_details(instance_id) if not sample else {
            "InstanceId": instance_id, "InstanceType": "t3.micro", "Tags": [{"Key": "Name", "Value": "GeneratedFindingInstanceName"}]}},
        "Service": {
            "ServiceName": "threat-detector", "Archived": False, "Count": 1, "ResourceRole": "ACTOR",
            "EventFirstSeen": stamp, "EventLastSeen": stamp, "Action": action,
            "AdditionalInfo": {"Value": json.dumps({"sample": sample}), "Type": "default"},
        },
    }
    try:
        ddb.put_item(TableName=TABLE, ConditionExpression="attribute_not_exists(Id)", Item={
            "Id": {"S": finding_id}, "UpdatedAt": {"S": stamp}, "Archived": {"BOOL": False},
            "Finding": {"S": json.dumps(finding)}, "InstanceId": {"S": instance_id}, "Type": {"S": ftype}})
    except ClientError as error:
        if error.response["Error"]["Code"] != "ConditionalCheckFailedException":
            raise
        repeat(finding_id, stamp)
        log.info(json.dumps({"step": "repeat", "finding_id": finding_id, "type": ftype, "instance_id": instance_id}))
        return finding_id
    announce(finding, sample)
    log.info(json.dumps({"step": "finding", "finding_id": finding_id, "type": ftype, "severity": severity,
                         "instance_id": instance_id, "sample": sample}))
    return finding_id


def repeat(finding_id, stamp):
    item = ddb.get_item(TableName=TABLE, Key={"Id": {"S": finding_id}}).get("Item")
    if not item:
        return
    finding = json.loads(item["Finding"]["S"])
    finding["Service"]["Count"] = int(finding["Service"].get("Count", 1)) + 1
    finding["Service"]["EventLastSeen"] = stamp
    finding["UpdatedAt"] = stamp
    ddb.update_item(TableName=TABLE, Key={"Id": {"S": finding_id}},
                    UpdateExpression="SET Finding = :f, UpdatedAt = :u",
                    ExpressionAttributeValues={":f": {"S": json.dumps(finding)}, ":u": {"S": stamp}})


def lower_keys(value):
    """GuardDuty API JSON (Id, Resource...) to the EventBridge detail shape (id, resource...)."""
    if isinstance(value, dict):
        return {(k[:1].lower() + k[1:]): lower_keys(v) for k, v in value.items()}
    if isinstance(value, list):
        return [lower_keys(v) for v in value]
    return value


def announce(finding, sample):
    detail = lower_keys(finding)
    detail["service"]["additionalInfo"] = {"sample": sample, "type": "default"}
    events.put_events(Entries=[{"Source": SOURCE, "DetailType": "GuardDuty Finding", "EventBusName": EVENT_BUS,
                                "Resources": [finding["Arn"]], "Detail": json.dumps(detail)}])


# --- detectors ------------------------------------------------------------------------------------
def domain_matches(name, domains):
    return any(name == d or name.endswith("." + d) for d in domains)


def dns_records(records, account, region):
    found = 0
    for rec in records:
        name = str(rec.get("query_name", "")).rstrip(".").lower()
        instance_id = (rec.get("srcids") or {}).get("instance")
        if not name or not instance_id:
            continue
        action = {"ActionType": "DNS_REQUEST", "DnsRequestAction": {"Domain": name, "Protocol": "UDP", "Blocked": False}}
        seen = parse_time(rec.get("query_timestamp"))
        if domain_matches(name, C2_DOMAINS):
            report("Backdoor:EC2/C&CActivity.B!DNS", 8.0, instance_id, f"Command and control server domain name queried by EC2 instance {instance_id}.",
                   f"EC2 instance {instance_id} is querying {name}, a domain associated with command-and-control activity.", action, account, region, seen_at=seen)
            found += 1
        elif domain_matches(name, MINING_DOMAINS):
            report("CryptoCurrency:EC2/BitcoinTool.B!DNS", 8.0, instance_id, f"Bitcoin-related domain name queried by EC2 instance {instance_id}.",
                   f"EC2 instance {instance_id} is querying {name}, a crypto-mining pool.", action, account, region, seen_at=seen)
            found += 1
        elif any(ENCODED_LABEL.match(label) for label in name.split(".")[:-2]) and not name.endswith("amazonaws.com"):
            report("Trojan:EC2/DNSDataExfiltration", 8.0, instance_id, f"Data exfiltration through DNS queries from EC2 instance {instance_id}.",
                   f"EC2 instance {instance_id} queried {name[:120]}, whose long encoded label looks like data tunnelled through DNS.", action, account, region, seen_at=seen)
            found += 1
    return found


def flow_records(lines, account, region):
    found = 0
    scans = {}
    for line in lines:
        f = line.split()
        if len(f) < 14 or f[0] != "2" or not f[5].isdigit() or not f[6].isdigit():
            continue
        eni, src, dst, sport, dport, action = f[2], f[3], f[4], int(f[5]), int(f[6]), f[12]
        instance_id, own_ips = eni_owner(eni)
        if not instance_id or src not in own_ips:
            continue  # only connections our instances start
        conn = {"ActionType": "NETWORK_CONNECTION", "NetworkConnectionAction": {
            "ConnectionDirection": "OUTBOUND", "Protocol": "TCP" if f[7] == "6" else "UDP" if f[7] == "17" else f[7],
            "Blocked": action == "REJECT", "RemoteIpDetails": {"IpAddressV4": dst},
            "RemotePortDetails": {"Port": dport}, "LocalPortDetails": {"Port": sport}}}
        seen = datetime.fromtimestamp(int(f[10]), timezone.utc) if f[10].isdigit() else None
        if is_public(dst) and dport in BACKDOOR_PORTS:
            report("Backdoor:EC2/C&CActivity.B", 8.0, instance_id, f"EC2 instance {instance_id} is communicating with a command-and-control port.",
                   f"EC2 instance {instance_id} opened a connection to {dst}:{dport}, a port used by reverse shells and botnets.", conn, account, region, seen_at=seen)
            found += 1
        elif is_public(dst) and dport in MINING_PORTS:
            report("CryptoCurrency:EC2/BitcoinTool.B", 8.0, instance_id, f"EC2 instance {instance_id} is communicating with a crypto-mining port.",
                   f"EC2 instance {instance_id} opened a connection to {dst}:{dport}, a port used by mining pools (stratum).", conn, account, region, seen_at=seen)
            found += 1
        scan = scans.setdefault(instance_id, {"targets": set(), "ports": set(), "conn": conn, "seen": seen})
        scan["targets"].add(dst)
        scan["ports"].add(dport)
    for instance_id, scan in scans.items():
        if len(scan["ports"]) >= PORTSCAN_DISTINCT or len(scan["targets"]) >= PORTSCAN_DISTINCT * 2:
            report("Recon:EC2/Portscan", 5.0, instance_id, f"EC2 instance {instance_id} is performing outbound port scans.",
                   f"EC2 instance {instance_id} contacted {len(scan['ports'])} ports on {len(scan['targets'])} hosts in a short window.",
                   scan["conn"], account, region, seen_at=scan["seen"])
            found += 1
    return found


def denied_api_call(event):
    d = event.get("detail") or {}
    principal = (d.get("userIdentity") or {}).get("principalId", "")
    instance_id = principal.split(":")[-1]
    if not re.fullmatch(r"i-[0-9a-f]{8,17}", instance_id):
        return 0
    api = f"{str(d.get('eventSource', '')).split('.')[0]}:{d.get('eventName', '')}"
    severity = 8.0 if SENSITIVE_API.match(api) else 5.0
    action = {"ActionType": "AWS_API_CALL", "AwsApiCallAction": {
        "Api": d.get("eventName"), "ServiceName": d.get("eventSource"), "CallerType": "Remote IP",
        "ErrorCode": d.get("errorCode"), "RemoteIpDetails": {"IpAddressV4": d.get("sourceIPAddress")}}}
    report("UnauthorizedAccess:EC2/InstanceCredentialMisuse", severity, instance_id,
           f"The role of EC2 instance {instance_id} was refused {api}.",
           f"A call to {api} made with the credentials of EC2 instance {instance_id} was refused ({d.get('errorCode')}). "
           "The instance may be compromised, or its credentials stolen.",
           action, event.get("account"), event.get("region"), seen_at=parse_time(d.get("eventTime")))
    return 1


def sample_findings(types, account, region):
    created = []
    for t in types:
        if t not in SAMPLE_TYPES:
            continue
        action = ({"ActionType": "DNS_REQUEST", "DnsRequestAction": {"Domain": "guarddutyc2activityb.com", "Protocol": "UDP", "Blocked": False}}
                  if "DNS" in t else {"ActionType": "NETWORK_CONNECTION", "NetworkConnectionAction": {
                      "ConnectionDirection": "OUTBOUND", "Protocol": "TCP", "Blocked": False,
                      "RemoteIpDetails": {"IpAddressV4": "198.51.100.7"}, "RemotePortDetails": {"Port": 4444}}})
        created.append(report(t, SAMPLE_TYPES[t], "i-99999999", f"[SAMPLE] {t}", f"Sample finding of type {t}, created for a response drill.",
                              action, account, region, sample=True))
    return created


def parse_time(value):
    if not value:
        return None
    try:
        return datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None


# --- entry point ----------------------------------------------------------------------------------
def handler(event, context):
    region = os.environ.get("AWS_REGION", "")
    account = (context.invoked_function_arn.split(":")[4] if context and getattr(context, "invoked_function_arn", None)
               else os.environ.get("ACCOUNT_ID", ""))
    if event.get("niletech") == "sample-findings":
        ids = sample_findings(event.get("types") or [], account, region)
        return {"created": len(ids), "ids": ids}
    if "awslogs" in event:
        data = json.loads(gzip.decompress(base64.b64decode(event["awslogs"]["data"])))
        if data.get("messageType") != "DATA_MESSAGE":
            return {"found": 0}
        account = data.get("owner") or account
        messages = [e["message"] for e in data.get("logEvents", [])]
        if "dns" in data.get("logGroup", ""):
            records = []
            for m in messages:
                try:
                    records.append(json.loads(m))
                except ValueError:
                    continue
            return {"found": dns_records(records, account, region)}
        return {"found": flow_records(messages, account, region)}
    if event.get("detail-type") == "AWS API Call via CloudTrail":
        return {"found": denied_api_call(event)}
    log.info(json.dumps({"step": "ignored", "keys": sorted(event)[:10]}))
    return {"found": 0}
