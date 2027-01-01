"""Response drills. Three safe ways to exercise detection and response:

1. Sample findings - GuardDuty's CreateSampleFindings API, or the NileTech threat detector's own sample
   findings when GuardDuty is not available (findings are marked as samples).
2. C2 DNS lookup on a drill instance - resolves GuardDuty's documented test domain from an instance
   tagged IR-Drill=true through SSM Run Command, producing a real Backdoor:EC2/C&CActivity.B!DNS finding
   (from GuardDuty, or from the threat detector through Route 53 Resolver query logs).
   This instance WILL be isolated by the playbook: use a throw-away instance.
3. Unauthorized API call - an EC2 call with DryRun=True that the platform role is not allowed to make.
   It changes nothing and is logged by CloudTrail with errorCode Client.UnauthorizedOperation,
   which the UnauthorizedAPICalls metric filter counts.
"""

import json
import re

from ..aws import AwsError, tags_of
from . import findings as gd

SAMPLE_TYPES = [
    "Backdoor:EC2/C&CActivity.B!DNS",
    "CryptoCurrency:EC2/BitcoinTool.B!DNS",
    "Trojan:EC2/DNSDataExfiltration",
    "Recon:EC2/Portscan",
    "UnauthorizedAccess:EC2/SSHBruteForce",
    "UnauthorizedAccess:IAMUser/InstanceCredentialExfiltration.OutsideAWS",
]
C2_TEST_DOMAIN = "guarddutyc2activityb.com"
DRY_RUN_TARGET = "i-00000000000000000"

def scenarios(config):
    detector = config.uses_detector
    source = "the NileTech threat detector" if detector else "GuardDuty"
    delay = "within about a minute" if detector else "within about 15 minutes"
    return [
        {"id": "sample-findings", "label": "Sample findings" if detector else "GuardDuty sample findings", "kind": "samples",
         "detail": f"{source[0].upper() + source[1:]} creates sample findings of the chosen types. They are marked as samples and point at a fake instance, so nothing is isolated; the platform opens drill incidents for high-severity EC2 types."},
        {"id": "c2-dns", "label": "Command-and-control DNS lookup", "kind": "ssm",
         "detail": f"Runs `dig {C2_TEST_DOMAIN}` (GuardDuty's test domain) on an instance tagged IR-Drill=true. {source[0].upper() + source[1:]} raises Backdoor:EC2/C&CActivity.B!DNS {delay} and the playbook isolates that instance."},
        {"id": "denied-call", "label": "Unauthorized API call", "kind": "cloudtrail",
         "detail": "Calls ec2:TerminateInstances with DryRun on a non-existent instance. The platform role is not allowed to do this, so CloudTrail records Client.UnauthorizedOperation and the UnauthorizedAPICalls alarm counts it. Nothing is changed."},
    ]


class DrillError(ValueError):
    pass


def drill_instances(aws):
    out = []
    for res in aws.paginate("ec2", "describe_instances", "Reservations",
                            Filters=[{"Name": f"tag:{aws.config.drill_tag}", "Values": ["true"]},
                                     {"Name": "instance-state-name", "Values": ["running"]}]):
        for i in res["Instances"]:
            tags = tags_of(i)
            out.append({"instance_id": i["InstanceId"], "name": tags.get("Name"), "quarantined": tags.get("Compromised") == "true"})
    return out


def sample_findings(aws, types):
    chosen = [t for t in types if t in SAMPLE_TYPES]
    if not chosen:
        raise DrillError("Choose at least one finding type.")
    if aws.config.uses_detector:
        result = aws.client("lambda").invoke(FunctionName=aws.config.detector_function, InvocationType="RequestResponse",
                                              Payload=json.dumps({"niletech": "sample-findings", "types": chosen}).encode())
        if result.get("FunctionError"):
            raise AwsError("error", f"The threat detector failed to create sample findings: {result['Payload'].read().decode(errors='replace')[:300]}")
        return f"Created sample findings: {', '.join(chosen)}"
    aws.client("guardduty").create_sample_findings(DetectorId=gd.detector_id(aws), FindingTypes=chosen)
    return f"Created sample findings: {', '.join(chosen)}"


def c2_dns(aws, instance_id):
    if not re.fullmatch(r"i-[0-9a-f]{8,17}", instance_id or ""):
        raise DrillError("Choose a drill instance.")
    allowed = {i["instance_id"]: i for i in drill_instances(aws)}
    if instance_id not in allowed:
        raise DrillError(f"Only running instances tagged {aws.config.drill_tag}=true can be used for drills.")
    if allowed[instance_id]["quarantined"]:
        raise DrillError("This instance is already isolated. Roll back the isolation or use another drill instance.")
    commands = [f"for i in 1 2 3; do dig +short {C2_TEST_DOMAIN} || nslookup {C2_TEST_DOMAIN} || getent hosts {C2_TEST_DOMAIN}; sleep 2; done; true"]
    result = aws.client("ssm").send_command(
        InstanceIds=[instance_id], DocumentName="AWS-RunShellScript", Comment="NileTech response drill: C2 DNS lookup",
        Parameters={"commands": commands}, TimeoutSeconds=60)
    expect = "a threat-detector finding within about a minute" if aws.config.uses_detector else "a GuardDuty finding within about 15 minutes"
    return f"SSM command {result['Command']['CommandId']} sent to {instance_id}; expect {expect}"


def denied_call(aws):
    try:
        aws.client("ec2").terminate_instances(InstanceIds=[DRY_RUN_TARGET], DryRun=True)
    except Exception as error:  # noqa: BLE001
        code = getattr(error, "response", {}).get("Error", {}).get("Code", "")
        if code in ("UnauthorizedOperation", "Client.UnauthorizedOperation"):
            return "CloudTrail recorded Client.UnauthorizedOperation for ec2:TerminateInstances (dry run). The alarm evaluates within 5 minutes."
        if code == "DryRunOperation":
            raise AwsError("error", "The platform role IS allowed to terminate instances. Remove that permission: it should never have it.", code)
        raise
    raise AwsError("error", "The call was not refused. Check the platform IAM policy.")
