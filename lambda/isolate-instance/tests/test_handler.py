"""Tests for the isolate-instance playbook against an emulated AWS account (moto).

    pip install boto3 moto
    python -m unittest discover -s lambda/isolate-instance/tests
"""
import importlib
import json
import os
import sys
import unittest

import boto3
from moto import mock_aws

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
REGION = "eu-north-1"


def finding(instance_id, sample=False, finding_id="f-123"):
    return {
        "region": REGION,
        "detail": {
            "id": finding_id, "type": "Backdoor:EC2/C&CActivity.B!DNS", "severity": 8, "accountId": "123456789012",
            "resource": {"resourceType": "Instance", "instanceDetails": {"instanceId": instance_id}},
            "service": {"additionalInfo": {"sample": sample}},
        },
    }


@mock_aws
class PlaybookTest(unittest.TestCase):
    def setUp(self):
        os.environ.update({"AWS_DEFAULT_REGION": REGION, "AWS_REGION": REGION, "AWS_ACCESS_KEY_ID": "x", "AWS_SECRET_ACCESS_KEY": "x"})
        self.ec2 = boto3.client("ec2", region_name=REGION)
        self.sns = boto3.client("sns", region_name=REGION)
        self.sqs = boto3.client("sqs", region_name=REGION)
        topic = self.sns.create_topic(Name="security-alerts")["TopicArn"]
        queue = self.sqs.create_queue(QueueName="mail")["QueueUrl"]
        qarn = self.sqs.get_queue_attributes(QueueUrl=queue, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
        self.sns.subscribe(TopicArn=topic, Protocol="sqs", Endpoint=qarn)
        self.queue = queue
        os.environ["SNS_TOPIC_ARN"] = topic

        self.vpc = self.ec2.create_vpc(CidrBlock="10.10.0.0/16")["Vpc"]["VpcId"]
        self.subnet = self.ec2.create_subnet(VpcId=self.vpc, CidrBlock="10.10.10.0/24", AvailabilityZone=REGION + "a")["Subnet"]["SubnetId"]
        self.app_sg = self.ec2.create_security_group(GroupName="app-sg", Description="app", VpcId=self.vpc)["GroupId"]
        self.qsg = self.ec2.create_security_group(GroupName="quarantine-sg", Description="q", VpcId=self.vpc)["GroupId"]
        ami = self.ec2.describe_images(Owners=["amazon"])["Images"][0]["ImageId"]
        self.ami = ami

        import handler
        self.handler = importlib.reload(handler)

    def launch(self, tags=None):
        spec = [{"ResourceType": "instance", "Tags": [{"Key": k, "Value": v} for k, v in (tags or {}).items()]}] if tags else []
        return self.ec2.run_instances(ImageId=self.ami, MinCount=1, MaxCount=1, SubnetId=self.subnet,
                                      SecurityGroupIds=[self.app_sg], TagSpecifications=spec)["Instances"][0]["InstanceId"]

    def tags(self, instance_id):
        inst = self.ec2.describe_instances(InstanceIds=[instance_id])["Reservations"][0]["Instances"][0]
        eni = inst["NetworkInterfaces"][0]["NetworkInterfaceId"]
        groups = self.ec2.describe_network_interfaces(NetworkInterfaceIds=[eni])["NetworkInterfaces"][0]["Groups"]
        return {t["Key"]: t["Value"] for t in inst.get("Tags", [])}, [g["GroupId"] for g in groups]

    def mails(self):
        out = self.sqs.receive_message(QueueUrl=self.queue, MaxNumberOfMessages=10).get("Messages", [])
        return [json.loads(m["Body"]) for m in out]

    def test_isolates_snapshots_tags_and_notifies(self):
        iid = self.launch({"Name": "web-1"})
        elb = boto3.client("elbv2", region_name=REGION)
        tg = elb.create_target_group(Name="app-tg", Protocol="HTTP", Port=80, VpcId=self.vpc, TargetType="instance")["TargetGroups"][0]["TargetGroupArn"]
        elb.register_targets(TargetGroupArn=tg, Targets=[{"Id": iid, "Port": 80}])

        calls = []
        original_modify = self.handler.ec2.modify_network_interface_attribute

        def spy(**kwargs):
            calls.append(kwargs)
            return original_modify(**kwargs)

        self.handler.ec2.modify_network_interface_attribute = spy
        result = self.handler.handler(finding(iid), None)

        self.assertEqual(result["status"], "isolated")
        tags, groups = self.tags(iid)
        # Every interface gets quarantine-sg and nothing else (moto also lists the launch groups here).
        self.assertTrue(calls)
        self.assertTrue(all(c["Groups"] == [self.qsg] for c in calls))
        self.assertIn(self.qsg, groups)
        self.assertEqual(tags["Compromised"], "true")
        self.assertEqual(tags["IR-Finding"], "f-123")
        self.assertEqual(tags["IR-OriginalSGs"], self.app_sg)
        self.assertRegex(tags["IR-IsolatedAt"], r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$")
        targets = elb.describe_target_health(TargetGroupArn=tg)["TargetHealthDescriptions"]
        self.assertFalse([t for t in targets if t["Target"]["Id"] == iid])
        snaps = self.ec2.describe_snapshots(OwnerIds=["self"], Filters=[{"Name": "tag:IR-Finding", "Values": ["f-123"]}])["Snapshots"]
        self.assertTrue(snaps)
        mail = self.mails()
        self.assertTrue(any("Isolated " + iid in m["Subject"] for m in mail))

    def test_load_balancing_unavailable_still_isolates(self):
        # New AWS accounts can't use Elastic Load Balancing until AWS verifies them; the read fails.
        from botocore.exceptions import ClientError

        iid = self.launch()

        class NoElb:
            def get_paginator(self, name):
                class Pages:
                    def paginate(self):
                        raise ClientError({"Error": {"Code": "OperationNotPermitted", "Message": "not supported for this account"}}, "DescribeTargetGroups")
                return Pages()

        original = self.handler.elbv2
        self.handler.elbv2 = NoElb()
        try:
            result = self.handler.handler(finding(iid), None)
        finally:
            self.handler.elbv2 = original
        self.assertEqual(result["status"], "isolated")
        tags, groups = self.tags(iid)
        self.assertEqual(tags["Compromised"], "true")
        self.assertIn(self.qsg, groups)
        self.assertTrue(any("target groups not checked" in m["Message"] for m in self.mails()))

    def test_snapshot_tags_do_not_collide_with_volume_tags(self):
        # AWS rejects CreateSnapshots when a copied volume tag repeats a key in TagSpecifications (moto doesn't).
        iid = self.launch()
        calls = []
        original = self.handler.ec2.create_snapshots

        def spy(**kwargs):
            calls.append(kwargs)
            return original(**kwargs)

        self.handler.ec2.create_snapshots = spy
        try:
            self.handler.handler(finding(iid), None)
        finally:
            self.handler.ec2.create_snapshots = original
        self.assertEqual(len(calls), 1)
        self.assertNotIn("CopyTagsFromSource", calls[0])
        keys = [t["Key"] for t in calls[0]["TagSpecifications"][0]["Tags"]]
        self.assertEqual(len(keys), len(set(keys)))

    def test_second_run_does_nothing(self):
        iid = self.launch()
        self.handler.handler(finding(iid), None)
        self.mails()
        self.assertEqual(self.handler.handler(finding(iid), None)["status"], "already_isolated")

    def test_retry_after_partial_run_keeps_original_groups(self):
        iid = self.launch()
        # A first attempt recorded the groups and quarantined the instance, then failed before tagging Compromised.
        self.ec2.create_tags(Resources=[iid], Tags=[{"Key": "IR-OriginalSGs", "Value": self.app_sg}, {"Key": "IR-Finding", "Value": "f-123"}])
        eni = self.ec2.describe_instances(InstanceIds=[iid])["Reservations"][0]["Instances"][0]["NetworkInterfaces"][0]["NetworkInterfaceId"]
        self.ec2.modify_network_interface_attribute(NetworkInterfaceId=eni, Groups=[self.qsg])
        self.handler.handler(finding(iid), None)
        tags, _ = self.tags(iid)
        self.assertEqual(tags["IR-OriginalSGs"], self.app_sg)

    def test_excluded_instance_is_only_reported(self):
        iid = self.launch({"IR-Exclude": "true"})
        self.assertEqual(self.handler.handler(finding(iid), None)["status"], "excluded")
        tags, groups = self.tags(iid)
        self.assertEqual(groups, [self.app_sg])
        self.assertNotIn("Compromised", tags)
        self.assertTrue(any("ACTION NEEDED" in m["Subject"] for m in self.mails()))

    def test_sample_finding_changes_nothing(self):
        iid = self.launch()
        self.assertEqual(self.handler.handler(finding(iid, sample=True), None)["status"], "sample")
        _, groups = self.tags(iid)
        self.assertEqual(groups, [self.app_sg])

    def test_unknown_instance(self):
        self.assertEqual(self.handler.handler(finding("i-0123456789abcdef0"), None)["status"], "not_found")

    def test_missing_quarantine_group_fails_loudly(self):
        self.ec2.delete_security_group(GroupId=self.qsg)
        iid = self.launch()
        with self.assertRaises(RuntimeError):
            self.handler.handler(finding(iid), None)

    def test_instance_in_auto_scaling_group_is_detached_not_terminated(self):
        asg = boto3.client("autoscaling", region_name=REGION)
        self.ec2.create_launch_template(LaunchTemplateName="app-lt", LaunchTemplateData={"ImageId": self.ami, "InstanceType": "t3.micro", "SecurityGroupIds": [self.app_sg]})
        asg.create_auto_scaling_group(AutoScalingGroupName="app", MinSize=1, MaxSize=2, DesiredCapacity=1,
                                      LaunchTemplate={"LaunchTemplateName": "app-lt"}, VPCZoneIdentifier=self.subnet)
        iid = asg.describe_auto_scaling_groups(AutoScalingGroupNames=["app"])["AutoScalingGroups"][0]["Instances"][0]["InstanceId"]
        self.assertEqual(self.handler.handler(finding(iid), None)["status"], "isolated")
        members = [i["InstanceId"] for i in asg.describe_auto_scaling_groups(AutoScalingGroupNames=["app"])["AutoScalingGroups"][0]["Instances"]]
        self.assertNotIn(iid, members)
        state = self.ec2.describe_instances(InstanceIds=[iid])["Reservations"][0]["Instances"][0]["State"]["Name"]
        self.assertEqual(state, "running")


if __name__ == "__main__":
    unittest.main()
