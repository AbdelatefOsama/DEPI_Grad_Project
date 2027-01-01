"""CloudWatch alarms, the automated-response pipeline (EventBridge → Lambda → DLQ) and log-source health."""

import re
from datetime import timedelta

from ..aws import NotConfigured, tags_of
from ..db import utcnow
from . import findings as gd


def alarms(aws):
    def load():
        items = aws.paginate("cloudwatch", "describe_alarms", "MetricAlarms", AlarmTypes=["MetricAlarm"])
        since = utcnow() - timedelta(hours=24)
        history = aws.paginate("cloudwatch", "describe_alarm_history", "AlarmHistoryItems",
                               HistoryItemType="StateUpdate", StartDate=since, EndDate=utcnow())
        fired = {}
        for item in history:
            if "to ALARM" in (item.get("HistorySummary") or ""):
                stamp = gd.parse_time(item.get("Timestamp"))
                entry = fired.setdefault(item["AlarmName"], {"count": 0, "last": None})
                entry["count"] += 1
                if stamp and (entry["last"] is None or stamp > entry["last"]):
                    entry["last"] = stamp
        out = []
        for a in items:
            name = a["AlarmName"]
            out.append({
                "name": name, "state": a.get("StateValue"), "reason": a.get("StateReason"),
                "updated_at": gd.parse_time(a.get("StateUpdatedTimestamp")), "description": a.get("AlarmDescription"),
                "namespace": a.get("Namespace"), "metric": a.get("MetricName"), "statistic": a.get("Statistic"),
                "period": a.get("Period"), "evaluation_periods": a.get("EvaluationPeriods"), "threshold": a.get("Threshold"),
                "comparison": a.get("ComparisonOperator"), "missing_data": a.get("TreatMissingData"),
                "actions": [arn.split(":")[-1] for arn in a.get("AlarmActions", [])], "actions_enabled": a.get("ActionsEnabled"),
                "alarms_24h": fired.get(name, {}).get("count", 0), "last_alarm_at": fired.get(name, {}).get("last"),
            })
        order = {"ALARM": 0, "INSUFFICIENT_DATA": 1, "OK": 2}
        return sorted(out, key=lambda x: (order.get(x["state"], 3), x["name"]))
    return aws.cached("cloudwatch:alarms", 30, load)


# ---------- automated response ----------
REPORT = re.compile(r"REPORT RequestId:\s*(\S+)\s+Duration:\s*([\d.]+) ms.*?Max Memory Used:\s*(\d+) MB", re.S)


def lambda_info(aws):
    def load():
        fn = aws.client("lambda").get_function_configuration(FunctionName=aws.config.isolate_function)
        return {
            "name": fn["FunctionName"], "runtime": fn.get("Runtime"), "timeout": fn.get("Timeout"), "memory": fn.get("MemorySize"),
            "role": (fn.get("Role") or "").split("/")[-1], "last_modified": fn.get("LastModified"), "state": fn.get("State"),
            "in_vpc": bool((fn.get("VpcConfig") or {}).get("SubnetIds")), "dlq": ((fn.get("DeadLetterConfig") or {}).get("TargetArn") or "").split(":")[-1] or None,
            "environment_keys": sorted((fn.get("Environment") or {}).get("Variables", {}).keys()),
        }
    return aws.cached("lambda:info", 120, load)


def lambda_metrics(aws):
    def load():
        cw = aws.client("cloudwatch")
        end = utcnow().replace(minute=0, second=0, microsecond=0) + timedelta(hours=1)
        start = end - timedelta(hours=24)
        dims = [{"Name": "FunctionName", "Value": aws.config.isolate_function}]
        queries = [{"Id": k.lower(), "MetricStat": {"Metric": {"Namespace": "AWS/Lambda", "MetricName": k, "Dimensions": dims},
                                                    "Period": 3600, "Stat": stat}}
                   for k, stat in (("Invocations", "Sum"), ("Errors", "Sum"), ("Throttles", "Sum"), ("Duration", "Average"))]
        result = cw.get_metric_data(MetricDataQueries=queries, StartTime=start, EndTime=end)
        series = {r["Id"]: dict(zip([gd.parse_time(t) for t in r["Timestamps"]], r["Values"])) for r in result["MetricDataResults"]}
        inv, err = series.get("invocations", {}), series.get("errors", {})
        dur = [v for v in series.get("duration", {}).values()]
        return {"invocations": int(sum(inv.values())), "errors": int(sum(err.values())),
                "throttles": int(sum(series.get("throttles", {}).values())),
                "avg_duration_ms": round(sum(dur) / len(dur), 1) if dur else None}
    return aws.cached("lambda:metrics", 120, load)


def lambda_runs(aws):
    def load():
        logs = aws.client("logs")
        group = f"/aws/lambda/{aws.config.isolate_function}"
        start = int((utcnow() - timedelta(hours=24) - gd.EPOCH).total_seconds() * 1000)
        runs = []
        for event in logs.filter_log_events(logGroupName=group, startTime=start, filterPattern="REPORT", limit=50).get("events", []):
            match = REPORT.search(event.get("message", ""))
            if match:
                runs.append({"request_id": match.group(1), "duration_ms": float(match.group(2)), "memory_mb": int(match.group(3)),
                             "at": gd.EPOCH + timedelta(milliseconds=event["timestamp"]), "error": None})
        errors = logs.filter_log_events(logGroupName=group, startTime=start, filterPattern='?ERROR ?"Task timed out"', limit=50).get("events", [])
        for event in errors:
            text = event.get("message", "")
            rid = re.search(r"([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})", text)
            for run in runs:
                if rid and run["request_id"] == rid.group(1):
                    run["error"] = text.strip()[:300]
        return sorted(runs, key=lambda r: r["at"], reverse=True)
    return aws.cached("lambda:runs", 60, load)


def dlq(aws):
    def load():
        sqs = aws.client("sqs")
        url = sqs.get_queue_url(QueueName=aws.config.dlq_name)["QueueUrl"]
        attrs = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["ApproximateNumberOfMessages", "ApproximateNumberOfMessagesNotVisible"])["Attributes"]
        return {"name": aws.config.dlq_name, "messages": int(attrs.get("ApproximateNumberOfMessages", 0)),
                "in_flight": int(attrs.get("ApproximateNumberOfMessagesNotVisible", 0))}
    return aws.cached("sqs:dlq", 60, load)


def instances_tagged(aws, key, value="true"):
    def load():
        out = []
        for res in aws.paginate("ec2", "describe_instances", "Reservations", Filters=[{"Name": f"tag:{key}", "Values": [value]}]):
            for inst in res.get("Instances", []):
                if inst.get("State", {}).get("Name") == "terminated":
                    continue
                tags = tags_of(inst)
                out.append({"instance_id": inst["InstanceId"], "name": tags.get("Name"), "state": inst.get("State", {}).get("Name"),
                            "vpc_id": inst.get("VpcId"), "private_ip": inst.get("PrivateIpAddress"),
                            "security_groups": [g.get("GroupName") for g in inst.get("SecurityGroups", [])]})
        return out
    return aws.cached(f"ec2:tagged:{key}={value}", 60, load)


# ---------- log sources ----------
def health(aws):
    def load():
        checks = []

        def add(name, fn):
            try:
                tone, detail, value = fn()
            except NotConfigured as error:
                tone, detail, value = "warn", str(error), "Not set up"
            except Exception as error:  # noqa: BLE001
                from ..aws import classify
                tone, detail, value = "warn", classify(error).message, "Unknown"
            checks.append({"name": name, "tone": tone, "detail": detail, "value": value})

        def detector():
            ok, detail = gd.detector_status(aws)
            return ("ok" if ok else "crit", detail, "Active" if ok else "Check")

        def guardduty():
            det = aws.client("guardduty").get_detector(DetectorId=gd.detector_id(aws))
            ok = det.get("Status") == "ENABLED"
            return ("ok" if ok else "crit", f"Detector {gd.detector_id(aws)[:12]}… · findings every {det.get('FindingPublishingFrequency', '').replace('_', ' ').lower()}", "Enabled" if ok else "Disabled")

        def cloudtrail():
            trails = aws.client("cloudtrail").describe_trails().get("trailList", [])
            if not trails:
                raise NotConfigured("No CloudTrail trail in this region.")
            logging_on = [t for t in trails if aws.client("cloudtrail").get_trail_status(Name=t["TrailARN"]).get("IsLogging")]
            names = ", ".join(t["Name"] for t in logging_on) or "none"
            return ("ok" if logging_on else "crit", f"Logging: {names}", f"{len(logging_on)}/{len(trails)} logging")

        def flow_logs():
            vpcs = [v["VpcId"] for v in aws.client("ec2").describe_vpcs().get("Vpcs", [])]
            logs = aws.client("ec2").describe_flow_logs().get("FlowLogs", [])
            covered = {f["ResourceId"] for f in logs if f.get("FlowLogStatus") == "ACTIVE"}
            n = len([v for v in vpcs if v in covered])
            return ("ok" if n == len(vpcs) else "warn", f"{n} of {len(vpcs)} VPCs deliver flow logs", f"{n}/{len(vpcs)} VPCs")

        def vpn():
            conns = [c for c in aws.client("ec2").describe_vpn_connections().get("VpnConnections", []) if c.get("State") == "available"]
            if not conns:
                gateways = [i for r in aws.client("ec2").describe_instances(Filters=[
                    {"Name": "tag:Role", "Values": ["vpn-gateway"]},
                    {"Name": "instance-state-name", "Values": ["running"]}]).get("Reservations", []) for i in r["Instances"]]
                if gateways:
                    return ("ok", f"{len(gateways)} strongSwan gateway(s) running (self-managed IPsec)", f"{len(gateways)} running")
                raise NotConfigured("No VPN: neither an AWS Site-to-Site VPN connection nor a strongSwan gateway.")
            tunnels = [t for c in conns for t in c.get("VgwTelemetry", [])]
            up = len([t for t in tunnels if t.get("Status") == "UP"])
            return ("ok" if up == len(tunnels) else "warn" if up else "crit", f"{len(conns)} connection(s)", f"{up}/{len(tunnels)} tunnels UP")

        if aws.config.uses_detector:
            add("Threat detector", detector)
        else:
            add("GuardDuty", guardduty)
        add("CloudTrail", cloudtrail)
        add("VPC Flow Logs", flow_logs)
        add("VPN", vpn)
        return checks
    return aws.cached("health", 60, load)
