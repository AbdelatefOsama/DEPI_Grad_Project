"""Response settings that live in AWS: the EventBridge rule (severity threshold and
on/off switch) and the SNS e-mail subscriptions of the alert topic."""

import json
import re

from ..aws import NotConfigured


def _rule(aws):
    cfg = aws.config
    return aws.client("events").describe_rule(Name=cfg.event_rule, EventBusName=cfg.event_bus)


def threshold_from_pattern(pattern):
    severity = (pattern.get("detail") or {}).get("severity") or []
    for item in severity:
        if isinstance(item, dict) and isinstance(item.get("numeric"), list):
            values = item["numeric"]
            for i in range(0, len(values) - 1, 2):
                if values[i] in (">=", ">"):
                    return float(values[i + 1])
    return None


def rule_info(aws):
    def load():
        rule = _rule(aws)
        pattern = json.loads(rule.get("EventPattern") or "{}")
        targets = aws.client("events").list_targets_by_rule(Rule=aws.config.event_rule, EventBusName=aws.config.event_bus).get("Targets", [])
        return {
            "name": rule["Name"], "arn": rule.get("Arn"), "state": rule.get("State"), "description": rule.get("Description"),
            "pattern": pattern, "threshold": threshold_from_pattern(pattern),
            "targets": [{"id": t.get("Id"), "arn": t.get("Arn"),
                         "dlq": (t.get("DeadLetterConfig") or {}).get("Arn"),
                         "retries": (t.get("RetryPolicy") or {}).get("MaximumRetryAttempts")} for t in targets],
        }
    return aws.cached("events:rule", 60, load)


def current_threshold(aws, fallback):
    try:
        value = rule_info(aws).get("threshold")
        return value if value is not None else fallback
    except Exception:  # noqa: BLE001 - the sync keeps working with the stored default
        return fallback


def set_threshold(aws, value):
    rule = _rule(aws)
    pattern = json.loads(rule.get("EventPattern") or "{}")
    pattern.setdefault("detail", {})["severity"] = [{"numeric": [">=", value]}]
    kwargs = {"Name": rule["Name"], "EventPattern": json.dumps(pattern), "State": rule.get("State", "ENABLED"),
              "EventBusName": aws.config.event_bus}
    if rule.get("Description"):
        kwargs["Description"] = rule["Description"]
    aws.client("events").put_rule(**kwargs)
    aws.invalidate("events:")


def set_enabled(aws, enabled):
    events = aws.client("events")
    if enabled:
        events.enable_rule(Name=aws.config.event_rule, EventBusName=aws.config.event_bus)
    else:
        events.disable_rule(Name=aws.config.event_rule, EventBusName=aws.config.event_bus)
    aws.invalidate("events:")


def _topic(aws):
    if not aws.config.sns_topic_arn:
        raise NotConfigured("Set NT_SNS_TOPIC_ARN to the ARN of the security-alerts topic.")
    return aws.config.sns_topic_arn


def recipients(aws):
    subs = aws.paginate("sns", "list_subscriptions_by_topic", "Subscriptions", TopicArn=_topic(aws))
    out = []
    for s in subs:
        if s.get("Protocol") not in ("email", "email-json"):
            continue
        arn = s.get("SubscriptionArn", "")
        out.append({"endpoint": s.get("Endpoint"), "protocol": s.get("Protocol"),
                    "pending": not arn.startswith("arn:"), "subscription_arn": arn if arn.startswith("arn:") else None})
    return sorted(out, key=lambda r: r["endpoint"] or "")


EMAIL = re.compile(r"[^@\s]+@[^@\s]+\.[^@\s]+")


def add_recipient(aws, email):
    if not EMAIL.fullmatch(email or ""):
        raise ValueError("Enter a valid e-mail address.")
    aws.client("sns").subscribe(TopicArn=_topic(aws), Protocol="email", Endpoint=email)


def remove_recipient(aws, subscription_arn):
    topic = _topic(aws)
    if not subscription_arn or not subscription_arn.startswith(topic + ":"):
        raise ValueError("That subscription doesn't belong to the alert topic.")
    aws.client("sns").unsubscribe(SubscriptionArn=subscription_arn)
