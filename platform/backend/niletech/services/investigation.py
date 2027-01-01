"""Log investigation with Amazon Athena over the central log bucket.

Only saved queries can run. Parameters are validated against strict patterns and
then placed in the SQL, so free text never reaches Athena.
Tables: docs/athena.sql creates both with partition projection on a `day` column
(yyyy/MM/dd), and every query filters on it so Athena only scans the days it needs.
"""

import re

from ..aws import NotConfigured

IPV4 = re.compile(r"^(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}$", re.ASCII)
INSTANCE = re.compile(r"^i-[0-9a-f]{8,17}$", re.ASCII)
HOURS = (1, 6, 24, 72, 168)

QUERIES = {
    "rejected-traffic": {
        "title": "Rejected traffic", "source": "flow", "params": [],
        "description": "Connections the security groups or NACLs rejected, grouped by source, destination and port.",
        "sql": """SELECT srcaddr, dstaddr, dstport, protocol, COUNT(*) AS flows, SUM(packets) AS packets
FROM {flow}
WHERE day >= date_format(current_timestamp - interval '{hours}' hour, '%Y/%m/%d') AND action = 'REJECT' AND "start" >= to_unixtime(current_timestamp - interval '{hours}' hour)
GROUP BY srcaddr, dstaddr, dstport, protocol
ORDER BY flows DESC
LIMIT 100""",
    },
    "top-talkers": {
        "title": "Top talkers", "source": "flow", "params": [],
        "description": "Pairs of addresses that moved the most data. Unexpected large outbound flows can mean exfiltration.",
        "sql": """SELECT srcaddr, dstaddr, SUM(bytes) AS bytes, SUM(packets) AS packets, COUNT(*) AS flows
FROM {flow}
WHERE day >= date_format(current_timestamp - interval '{hours}' hour, '%Y/%m/%d') AND action = 'ACCEPT' AND "start" >= to_unixtime(current_timestamp - interval '{hours}' hour)
GROUP BY srcaddr, dstaddr
ORDER BY bytes DESC
LIMIT 50""",
    },
    "ip-activity": {
        "title": "Activity for an IP address", "source": "flow", "params": ["ip"],
        "description": "Every flow to or from one address, newest first.",
        "sql": """SELECT from_unixtime("start") AS start_time, srcaddr, srcport, dstaddr, dstport, protocol, action, bytes
FROM {flow}
WHERE day >= date_format(current_timestamp - interval '{hours}' hour, '%Y/%m/%d') AND (srcaddr = '{ip}' OR dstaddr = '{ip}') AND "start" >= to_unixtime(current_timestamp - interval '{hours}' hour)
ORDER BY "start" DESC
LIMIT 200""",
    },
    "sg-changes": {
        "title": "Security group and NACL changes", "source": "trail", "params": [],
        "description": "Who changed firewall rules, from where, and whether the call succeeded.",
        "sql": """SELECT eventtime, eventname, useridentity.arn AS who, sourceipaddress, errorcode, requestparameters
FROM {trail}
WHERE eventname IN ('AuthorizeSecurityGroupIngress', 'AuthorizeSecurityGroupEgress', 'RevokeSecurityGroupIngress',
                    'RevokeSecurityGroupEgress', 'CreateSecurityGroup', 'DeleteSecurityGroup', 'ModifySecurityGroupRules',
                    'CreateNetworkAcl', 'CreateNetworkAclEntry', 'DeleteNetworkAcl', 'DeleteNetworkAclEntry',
                    'ReplaceNetworkAclEntry', 'ReplaceNetworkAclAssociation')
  AND day >= date_format(current_timestamp - interval '{hours}' hour, '%Y/%m/%d')
  AND from_iso8601_timestamp(eventtime) >= current_timestamp - interval '{hours}' hour
ORDER BY eventtime DESC
LIMIT 200""",
    },
    "denied-calls": {
        "title": "Denied API calls", "source": "trail", "params": [],
        "description": "API calls refused for missing permissions. Bursts can mean stolen credentials probing the account.",
        "sql": """SELECT eventtime, eventsource, eventname, useridentity.arn AS who, sourceipaddress, errorcode
FROM {trail}
WHERE errorcode IN ('AccessDenied', 'UnauthorizedOperation', 'Client.UnauthorizedOperation', 'AccessDeniedException')
  AND day >= date_format(current_timestamp - interval '{hours}' hour, '%Y/%m/%d')
  AND from_iso8601_timestamp(eventtime) >= current_timestamp - interval '{hours}' hour
ORDER BY eventtime DESC
LIMIT 200""",
    },
    "instance-activity": {
        "title": "API activity for an instance", "source": "trail", "params": ["instance"],
        "description": "Calls that mention one instance: isolation, tagging, snapshots, start and stop.",
        "sql": """SELECT eventtime, eventname, useridentity.arn AS who, sourceipaddress, errorcode
FROM {trail}
WHERE (requestparameters LIKE '%{instance}%' OR responseelements LIKE '%{instance}%')
  AND day >= date_format(current_timestamp - interval '{hours}' hour, '%Y/%m/%d')
  AND from_iso8601_timestamp(eventtime) >= current_timestamp - interval '{hours}' hour
ORDER BY eventtime DESC
LIMIT 200""",
    },
}


class QueryError(ValueError):
    pass


def catalogue(aws):
    cfg = aws.config
    return {"configured": bool(cfg.athena_database), "database": cfg.athena_database, "workgroup": cfg.athena_workgroup,
            "flow_table": cfg.athena_flow_table, "trail_table": cfg.athena_trail_table, "hours": HOURS,
            "queries": [{"id": k, "title": q["title"], "description": q["description"], "source": q["source"], "params": q["params"]}
                        for k, q in QUERIES.items()]}


def render(aws, query_id, params):
    q = QUERIES.get(query_id)
    if not q:
        raise QueryError("Unknown query.")
    try:
        hours = int(params.get("hours", 24))
    except (TypeError, ValueError):
        hours = 0
    if hours not in HOURS:
        raise QueryError("Choose a time range from the list.")
    values = {"hours": hours, "flow": _table(aws.config.athena_flow_table), "trail": _table(aws.config.athena_trail_table)}
    if "ip" in q["params"]:
        ip = str(params.get("ip", "")).strip()
        if not IPV4.match(ip):
            raise QueryError("Enter an IPv4 address such as 10.10.11.25.")
        values["ip"] = ip
    if "instance" in q["params"]:
        instance = str(params.get("instance", "")).strip()
        if not INSTANCE.match(instance):
            raise QueryError("Enter an instance ID such as i-0a7c3e91f2d4b6058.")
        values["instance"] = instance
    return q["sql"].format(**values)


def _table(name):
    if not re.fullmatch(r"[A-Za-z0-9_]+(\.[A-Za-z0-9_]+)?", name or ""):
        raise NotConfigured("The Athena table names in the configuration are not valid.")
    return name


def start(aws, query_id, params):
    cfg = aws.config
    if not cfg.athena_database:
        raise NotConfigured("Set NT_ATHENA_DATABASE (and the table names) to use log investigation.")
    sql = render(aws, query_id, params)
    kwargs = {"QueryString": sql, "QueryExecutionContext": {"Database": cfg.athena_database}, "WorkGroup": cfg.athena_workgroup}
    if cfg.athena_output:
        kwargs["ResultConfiguration"] = {"OutputLocation": cfg.athena_output}
    execution = aws.client("athena").start_query_execution(**kwargs)
    return {"execution_id": execution["QueryExecutionId"], "sql": sql}


def result(aws, execution_id):
    if not re.fullmatch(r"[0-9a-f-]{36}", execution_id or ""):
        raise QueryError("Unknown query run.")
    athena = aws.client("athena")
    info = athena.get_query_execution(QueryExecutionId=execution_id)["QueryExecution"]
    state = info["Status"]["State"]
    stats = info.get("Statistics", {})
    out = {"state": state, "reason": info["Status"].get("StateChangeReason"),
           "scanned_bytes": stats.get("DataScannedInBytes"), "runtime_ms": stats.get("EngineExecutionTimeInMillis")}
    if state == "SUCCEEDED":
        page = athena.get_query_results(QueryExecutionId=execution_id, MaxResults=201)
        rows = page["ResultSet"]["Rows"]
        columns = [c.get("VarCharValue", "") for c in rows[0]["Data"]] if rows else []
        out["columns"] = columns
        out["rows"] = [[c.get("VarCharValue") for c in r["Data"]] for r in rows[1:]]
        out["truncated"] = bool(page.get("NextToken"))
    return out
