"""isolate-instance - automated containment for GuardDuty EC2 findings (FR-31, FR-32, UC-07).

Triggered by the EventBridge rule guardduty-high-ec2 (severity >= 7, resource type Instance).

For the instance named in the finding it:
  1. skips sample findings and instances tagged IR-Exclude=true (notification only);
  2. records the original security groups in the tag IR-OriginalSGs (used by the rollback);
  3. detaches the instance from its Auto Scaling group, so it is kept as evidence, not replaced and terminated;
  4. replaces the security groups of every network interface with quarantine-sg (no rules);
  5. deregisters it from every load-balancer target group;
  6. snapshots all attached EBS volumes, tagged IR-Finding=<finding id>;
  7. tags it Compromised=true, IR-Finding, IR-IsolatedAt;
  8. publishes an SNS e-mail with the finding, the instance and every action taken.

Each step is logged as one JSON line. A failure raises, so Lambda retries and then sends the event
to the dead-letter queue, and the IsolateInstanceErrors alarm notifies the team (NFR-18).
The NileTech security platform reads the same tags to follow the playbook and to roll it back.
"""

import json
import logging
import os
from datetime import datetime, timezone

import boto3
from botocore.exceptions import ClientError

log = logging.getLogger()
log.setLevel(logging.INFO)

ec2 = boto3.client("ec2")
elbv2 = boto3.client("elbv2")
autoscaling = boto3.client("autoscaling")
sns = boto3.client("sns")

TOPIC_ARN = os.environ["SNS_TOPIC_ARN"]
QUARANTINE_SG_NAME = os.environ.get("QUARANTINE_SG_NAME", "quarantine-sg")
EXCLUDE_TAG = os.environ.get("EXCLUDE_TAG", "IR-Exclude")
CONSOLE = "https://{region}.console.aws.amazon.com"


def audit(step, **fields):
    log.info(json.dumps({"step": step, **fields}, default=str))


def now_iso():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def tags_of(resource):
    return {t["Key"]: t["Value"] for t in resource.get("Tags", [])}


def notify(subject, finding, instance_id, actions, note=""):
    region = finding.get("region") or os.environ.get("AWS_REGION", "")
    lines = [
        note or "Automated containment report.",
        "",
        f"Finding type : {finding.get('type')}",
        f"Severity     : {finding.get('severity')}",
        f"Finding ID   : {finding.get('id')}",
        f"Instance     : {instance_id or '-'}",
        f"Account      : {finding.get('accountId')}",
        f"Region       : {region}",
        "",
        "Actions taken:",
    ]
    lines += [f"  - {a}" for a in actions] or ["  - none"]
    lines += [
        "",
        "Links:",
        f"  GuardDuty finding : {CONSOLE.format(region=region)}/guardduty/home?region={region}#/findings?fId={finding.get('id')}",
        f"  Instance          : {CONSOLE.format(region=region)}/ec2/home?region={region}#InstanceDetails:instanceId={instance_id}",
        f"  Playbook logs     : {CONSOLE.format(region=region)}/cloudwatch/home?region={region}#logsV2:log-groups/log-group/$252Faws$252Flambda$252Fisolate-instance",
        "",
        "Next: follow the IR runbook (investigate with Athena, analyse the snapshot, eradicate, recover).",
        "False positive? Use Rollback in the NileTech security platform to restore the original security groups.",
    ]
    sns.publish(TopicArn=TOPIC_ARN, Subject=subject[:100], Message="\n".join(lines))
    audit("notify", subject=subject, instance_id=instance_id)


def quarantine_group(vpc_id):
    groups = ec2.describe_security_groups(Filters=[
        {"Name": "vpc-id", "Values": [vpc_id]},
        {"Name": "group-name", "Values": [QUARANTINE_SG_NAME]},
    ])["SecurityGroups"]
    if not groups:
        raise RuntimeError(f"No security group named {QUARANTINE_SG_NAME} in {vpc_id}")
    return groups[0]["GroupId"]


def detach_from_asg(instance_id, tags, actions):
    group = tags.get("aws:autoscaling:groupName")
    if not group:
        return
    try:
        autoscaling.detach_instances(InstanceIds=[instance_id], AutoScalingGroupName=group, ShouldDecrementDesiredCapacity=False)
        actions.append(f"Detached from Auto Scaling group {group} (kept as evidence; the group launches a replacement)")
        audit("detach_asg", instance_id=instance_id, group=group)
    except ClientError as error:
        if "is not part of Auto Scaling group" in str(error) or error.response["Error"]["Code"] == "ValidationError":
            audit("detach_asg_skipped", instance_id=instance_id, reason=str(error))
        else:
            raise


def deregister_targets(instance_id, vpc_id, actions):
    # The instance is already quarantined at this point. If load balancing isn't available to the
    # account (new accounts until AWS verifies them) or can't be read, record that and carry on:
    # failing here would leave an isolated instance without its Compromised tag and report.
    paginator = elbv2.get_paginator("describe_target_groups")
    try:
        pages = list(paginator.paginate())
    except ClientError as error:
        actions.append(f"Load-balancer target groups not checked ({error.response['Error']['Code']}); deregister it by hand if it serves traffic")
        audit("deregister_skipped", instance_id=instance_id, reason=str(error))
        return
    for page in pages:
        for tg in page["TargetGroups"]:
            if tg.get("TargetType") != "instance" or tg.get("VpcId") != vpc_id:
                continue
            health = elbv2.describe_target_health(TargetGroupArn=tg["TargetGroupArn"])["TargetHealthDescriptions"]
            targets = [h["Target"] for h in health if h["Target"]["Id"] == instance_id]
            if targets:
                elbv2.deregister_targets(TargetGroupArn=tg["TargetGroupArn"], Targets=targets)
                actions.append(f"Deregistered from target group {tg['TargetGroupName']}")
                audit("deregister", instance_id=instance_id, target_group=tg["TargetGroupArn"])


def handler(event, context):
    finding = dict(event.get("detail") or {})
    finding.setdefault("region", event.get("region"))
    finding_id = finding.get("id", "unknown")
    instance_id = ((finding.get("resource") or {}).get("instanceDetails") or {}).get("instanceId")
    sample = bool(((finding.get("service") or {}).get("additionalInfo") or {}).get("sample"))
    audit("received", finding_id=finding_id, type=finding.get("type"), severity=finding.get("severity"),
          instance_id=instance_id, sample=sample)

    if not instance_id:
        audit("skip", reason="finding names no instance")
        return {"status": "skipped"}

    if sample:
        notify(f"[NileTech] Sample finding (no action): {finding.get('type')}", finding, instance_id, [],
               "GuardDuty sample finding: the playbook ran its checks but changed nothing.")
        return {"status": "sample"}

    try:
        reservations = ec2.describe_instances(InstanceIds=[instance_id])["Reservations"]
    except ClientError as error:
        if error.response["Error"]["Code"].startswith("InvalidInstanceID"):
            notify(f"[NileTech] Finding for unknown instance {instance_id}", finding, instance_id, [],
                   "The instance in this finding no longer exists or is in another account. Nothing was changed.")
            return {"status": "not_found"}
        raise
    instance = reservations[0]["Instances"][0]
    tags = tags_of(instance)
    actions = []

    if tags.get(EXCLUDE_TAG) == "true":
        notify(f"[NileTech] ACTION NEEDED: {finding.get('type')} on excluded {instance_id}", finding, instance_id, [],
               f"The instance is tagged {EXCLUDE_TAG}=true, so it was NOT isolated. Investigate and isolate it by hand if needed.")
        return {"status": "excluded"}

    if tags.get("Compromised") == "true":
        audit("skip", reason="already isolated", instance_id=instance_id, by_finding=tags.get("IR-Finding"))
        return {"status": "already_isolated"}

    vpc_id = instance["VpcId"]
    qsg = quarantine_group(vpc_id)
    interfaces = instance.get("NetworkInterfaces", [])
    primary = next((n for n in interfaces if n["Attachment"]["DeviceIndex"] == 0), interfaces[0])

    # 1. Remember the original groups first, so a rollback is always possible. On a retry after a
    #    partial run, keep the value recorded the first time (the groups may already be quarantine-sg).
    if tags.get("IR-Finding") == finding_id and tags.get("IR-OriginalSGs"):
        original = tags["IR-OriginalSGs"]
    else:
        original = ",".join(g["GroupId"] for g in primary["Groups"] if g["GroupId"] != qsg)
    ec2.create_tags(Resources=[instance_id], Tags=[
        {"Key": "IR-OriginalSGs", "Value": original},
        {"Key": "IR-Finding", "Value": finding_id},
    ])
    audit("record_groups", instance_id=instance_id, original=original)

    # 2. Keep the instance: an Auto Scaling group would terminate it once it fails health checks.
    detach_from_asg(instance_id, tags, actions)

    # 3. Quarantine every interface.
    for eni in interfaces:
        ec2.modify_network_interface_attribute(NetworkInterfaceId=eni["NetworkInterfaceId"], Groups=[qsg])
    actions.append(f"Security groups replaced by {QUARANTINE_SG_NAME} ({qsg}); original: {original or 'none'}")
    audit("quarantine", instance_id=instance_id, quarantine_sg=qsg, interfaces=[e["NetworkInterfaceId"] for e in interfaces])

    # 4. Out of service.
    deregister_targets(instance_id, vpc_id, actions)

    # 5. Evidence.
    snapshots = ec2.create_snapshots(
        InstanceSpecification={"InstanceId": instance_id, "ExcludeBootVolume": False},
        Description=f"Forensic snapshot for GuardDuty finding {finding_id}",
        TagSpecifications=[{"ResourceType": "snapshot", "Tags": [
            {"Key": "IR-Finding", "Value": finding_id},
            {"Key": "IR-Instance", "Value": instance_id},
            {"Key": "Name", "Value": f"forensic-{instance_id}"},
        ]}],
        # No CopyTagsFromSource="volume": a volume's own Name tag collides with the Name above and AWS
        # rejects the call (InvalidParameterCombination: Tag (Name) is already defined), seen 2026-11-23.
    )["Snapshots"]
    ids = [s["SnapshotId"] for s in snapshots]
    actions.append(f"Forensic snapshots started: {', '.join(ids) or 'no volumes'}")
    audit("snapshot", instance_id=instance_id, snapshots=ids)

    # 6. Mark it.
    isolated_at = now_iso()
    ec2.create_tags(Resources=[instance_id], Tags=[
        {"Key": "Compromised", "Value": "true"},
        {"Key": "IR-IsolatedAt", "Value": isolated_at},
    ])
    actions.append(f"Tagged Compromised=true, IR-Finding, IR-IsolatedAt={isolated_at}, IR-OriginalSGs")
    audit("tag", instance_id=instance_id, isolated_at=isolated_at)

    # 7. Tell the team.
    notify(f"[NileTech] Isolated {instance_id}: {finding.get('type')}", finding, instance_id, actions)
    return {"status": "isolated", "instance_id": instance_id, "snapshots": ids}
