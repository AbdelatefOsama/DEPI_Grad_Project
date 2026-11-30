"""Tests for the threat detector against an emulated AWS account (moto).

    pip install boto3 moto
    python -m unittest discover -s lambda/threat-detector/tests
"""
import base64
import gzip
import importlib
import json
import os
import sys
import time
import unittest

import boto3
from moto import mock_aws

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
REGION = "eu-north-1"
ACCOUNT = "123456789012"


class Ctx:
    invoked_function_arn = f"arn:aws:lambda:{REGION}:{ACCOUNT}:function:threat-detector"


def awslogs(group, messages):
    payload = {"messageType": "DATA_MESSAGE", "owner": ACCOUNT, "logGroup": group, "logStream": "s",
               "logEvents": [{"id": str(i), "timestamp": int(time.time() * 1000), "message": m} for i, m in enumerate(messages)]}
    return {"awslogs": {"data": base64.b64encode(gzip.compress(json.dumps(payload).encode())).decode()}}


@mock_aws
class DetectorTest(unittest.TestCase):
    def setUp(self):
        os.environ.update({"AWS_DEFAULT_REGION": REGION, "AWS_REGION": REGION, "AWS_ACCESS_KEY_ID": "x", "AWS_SECRET_ACCESS_KEY": "x",
                           "FINDINGS_TABLE": "niletech-findings"})
        self.ec2 = boto3.client("ec2", region_name=REGION)
        self.ddb = boto3.client("dynamodb", region_name=REGION)
        self.ddb.create_table(TableName="niletech-findings", BillingMode="PAY_PER_REQUEST",
                              AttributeDefinitions=[{"AttributeName": "Id", "AttributeType": "S"}],
                              KeySchema=[{"AttributeName": "Id", "KeyType": "HASH"}])
        # Capture what the detector announces on EventBridge, the way the response rule would see it.
        sqs = boto3.client("sqs", region_name=REGION)
        self.queue = sqs.create_queue(QueueName="announced")["QueueUrl"]
        qarn = sqs.get_queue_attributes(QueueUrl=self.queue, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
        ev = boto3.client("events", region_name=REGION)
        ev.put_rule(Name="guardduty-high-ec2", EventPattern=json.dumps({
            "source": ["aws.guardduty", "niletech.detector"], "detail-type": ["GuardDuty Finding"],
            "detail": {"severity": [{"numeric": [">=", 7]}], "resource": {"resourceType": ["Instance"]}}}))
        ev.put_targets(Rule="guardduty-high-ec2", Targets=[{"Id": "q", "Arn": qarn}])
        self.sqs = sqs
        vpc = self.ec2.create_vpc(CidrBlock="10.10.0.0/16")["Vpc"]["VpcId"]
        subnet = self.ec2.create_subnet(VpcId=vpc, CidrBlock="10.10.10.0/24")["Subnet"]["SubnetId"]
        ami = self.ec2.describe_images(Owners=["amazon"])["Images"][0]["ImageId"]
        inst = self.ec2.run_instances(ImageId=ami, MinCount=1, MaxCount=1, SubnetId=subnet,
                                      TagSpecifications=[{"ResourceType": "instance", "Tags": [{"Key": "Name", "Value": "web-1"}]}])["Instances"][0]
        self.iid = inst["InstanceId"]
        self.eni = inst["NetworkInterfaces"][0]["NetworkInterfaceId"]
        self.ip = inst["PrivateIpAddress"]
        import handler
        self.h = importlib.reload(handler)

    def items(self):
        return [json.loads(i["Finding"]["S"]) for i in self.ddb.scan(TableName="niletech-findings")["Items"]]

    def announced(self):
        msgs = self.sqs.receive_message(QueueUrl=self.queue, MaxNumberOfMessages=10).get("Messages", [])
        return [json.loads(m["Body"]) for m in msgs]

    def flow(self, dst, dport, action="ACCEPT", src=None):
        now = int(time.time())
        return f"2 {ACCOUNT} {self.eni} {src or self.ip} {dst} 49152 {dport} 6 10 840 {now - 60} {now} {action} OK"

    def test_c2_domain_lookup_is_a_high_finding_and_reaches_the_response_rule(self):
        rec = {"query_name": "guarddutyc2activityb.com.", "query_type": "A", "srcaddr": self.ip,
               "srcids": {"instance": self.iid}, "query_timestamp": "2026-11-18T10:00:00Z"}
        out = self.h.handler(awslogs("/niletech/dns-query-logs", [json.dumps(rec)]), Ctx())
        self.assertEqual(out["found"], 1)
        [finding] = self.items()
        self.assertEqual(finding["Type"], "Backdoor:EC2/C&CActivity.B!DNS")
        self.assertEqual(finding["Severity"], 8.0)
        self.assertEqual(finding["Resource"]["InstanceDetails"]["InstanceId"], self.iid)
        self.assertEqual(finding["Service"]["Action"]["DnsRequestAction"]["Domain"], "guarddutyc2activityb.com")
        self.assertTrue(finding["Id"].startswith("nt-"))
        [event] = self.announced()
        self.assertEqual(event["source"], "niletech.detector")
        self.assertEqual(event["detail"]["resource"]["instanceDetails"]["instanceId"], self.iid)
        self.assertIs(event["detail"]["service"]["additionalInfo"]["sample"], False)

    def test_ordinary_dns_is_ignored(self):
        recs = [{"query_name": n, "srcids": {"instance": self.iid}} for n in
                ("ssm.eu-north-1.amazonaws.com.", "www.example.com.", "al2023-repos-eu-north-1-de612dc2.s3.dualstack.eu-north-1.amazonaws.com.")]
        self.assertEqual(self.h.handler(awslogs("/niletech/dns-query-logs", [json.dumps(r) for r in recs]), Ctx())["found"], 0)
        self.assertEqual(self.items(), [])

    def test_dns_tunnelling_is_detected(self):
        label = "a" * 20 + "4f2b9c0d1e7a6b5c8d9e0f1a2b3c4d5e6f7a8b9c"
        rec = {"query_name": f"{label}.exfil.example.net.", "srcids": {"instance": self.iid}}
        self.h.handler(awslogs("/niletech/dns-query-logs", [json.dumps(rec)]), Ctx())
        self.assertEqual(self.items()[0]["Type"], "Trojan:EC2/DNSDataExfiltration")

    def test_reverse_shell_port_and_repeat_counting(self):
        lines = [self.flow("185.220.101.5", 4444), self.flow("185.220.101.5", 4444)]
        self.h.handler(awslogs("/niletech/vpc-flow-logs", lines), Ctx())
        [finding] = self.items()
        self.assertEqual(finding["Type"], "Backdoor:EC2/C&CActivity.B")
        self.assertEqual(finding["Service"]["Count"], 2)
        self.assertEqual(len(self.announced()), 1)  # announced once, counted twice

    def test_mining_port_detected_but_internal_traffic_ignored(self):
        self.h.handler(awslogs("/niletech/vpc-flow-logs", [self.flow("10.20.1.5", 4444), self.flow("45.76.12.34", 3333)]), Ctx())
        types = [f["Type"] for f in self.items()]
        self.assertEqual(types, ["CryptoCurrency:EC2/BitcoinTool.B"])

    def test_inbound_traffic_is_not_attributed_to_the_instance(self):
        line = self.flow(self.ip, 4444, src="203.0.113.50")
        self.assertEqual(self.h.handler(awslogs("/niletech/vpc-flow-logs", [line]), Ctx())["found"], 0)

    def test_outbound_port_scan_is_medium(self):
        lines = [self.flow("10.10.10.200", port, action="REJECT") for port in range(1, 40)]
        self.h.handler(awslogs("/niletech/vpc-flow-logs", lines), Ctx())
        [finding] = self.items()
        self.assertEqual(finding["Type"], "Recon:EC2/Portscan")
        self.assertEqual(finding["Severity"], 5.0)
        self.assertEqual(self.announced(), [])  # below the response threshold

    def test_denied_call_with_instance_credentials(self):
        event = {"detail-type": "AWS API Call via CloudTrail", "account": ACCOUNT, "region": REGION, "detail": {
            "eventSource": "ec2.amazonaws.com", "eventName": "TerminateInstances", "errorCode": "Client.UnauthorizedOperation",
            "sourceIPAddress": "10.10.10.15", "eventTime": "2026-11-18T10:00:00Z",
            "userIdentity": {"type": "AssumedRole", "principalId": f"AROAEXAMPLE:{self.iid}"}}}
        self.assertEqual(self.h.handler(event, Ctx())["found"], 1)
        [finding] = self.items()
        self.assertEqual(finding["Severity"], 8.0)
        self.assertEqual(finding["Service"]["Action"]["AwsApiCallAction"]["Api"], "TerminateInstances")

    def test_denied_call_by_a_person_is_not_an_instance_finding(self):
        event = {"detail-type": "AWS API Call via CloudTrail", "detail": {
            "eventSource": "iam.amazonaws.com", "eventName": "CreateUser", "errorCode": "AccessDenied",
            "userIdentity": {"type": "AssumedRole", "principalId": "AROAEXAMPLE:mazen@example.com"}}}
        self.assertEqual(self.h.handler(event, Ctx())["found"], 0)

    def test_sample_findings_are_marked(self):
        out = self.h.handler({"niletech": "sample-findings", "types": ["Backdoor:EC2/C&CActivity.B!DNS", "Bogus:Type"]}, Ctx())
        self.assertEqual(out["created"], 1)
        [finding] = self.items()
        self.assertEqual(json.loads(finding["Service"]["AdditionalInfo"]["Value"])["sample"], True)
        self.assertEqual(finding["Resource"]["InstanceDetails"]["InstanceId"], "i-99999999")
        [event] = self.announced()
        self.assertIs(event["detail"]["service"]["additionalInfo"]["sample"], True)


if __name__ == "__main__":
    unittest.main()
