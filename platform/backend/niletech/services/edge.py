"""Edge security: AWS WAF web ACL, its CloudWatch metrics and sampled requests, and the CloudFront distribution."""

from collections import Counter, defaultdict
from datetime import timedelta

from ..aws import NotConfigured
from ..db import utcnow
from . import findings as gd


def _acl_ref(aws):
    cfg = aws.config
    if not (cfg.waf_web_acl_name and cfg.waf_web_acl_id):
        raise NotConfigured("Set NT_WAF_WEB_ACL_NAME and NT_WAF_WEB_ACL_ID to the web ACL in front of CloudFront.")
    return {"Name": cfg.waf_web_acl_name, "Id": cfg.waf_web_acl_id, "Scope": cfg.waf_scope}


def web_acl(aws):
    def load():
        acl = aws.client("wafv2", aws.config.waf_region).get_web_acl(**_acl_ref(aws))["WebACL"]
        rules = []
        for r in sorted(acl.get("Rules", []), key=lambda r: r.get("Priority", 0)):
            stmt = r.get("Statement", {})
            if "ManagedRuleGroupStatement" in stmt:
                kind = f"Managed · {stmt['ManagedRuleGroupStatement'].get('VendorName')}"
            elif "RateBasedStatement" in stmt:
                kind = f"Rate-based · {stmt['RateBasedStatement'].get('Limit')} requests / {stmt['RateBasedStatement'].get('EvaluationWindowSec', 300) // 60} min per IP"
            elif "IPSetReferenceStatement" in stmt:
                kind = "IP set"
            elif "GeoMatchStatement" in stmt:
                kind = "Geo match"
            else:
                kind = "Custom"
            action = next(iter(r.get("Action") or {}), None) or ("Override: " + next(iter(r.get("OverrideAction") or {"None": 1})))
            rules.append({"priority": r.get("Priority"), "name": r["Name"], "kind": kind,
                          "action": action.capitalize() if action else "", "metric": (r.get("VisibilityConfig") or {}).get("MetricName")})
        return {"name": acl["Name"], "arn": acl["ARN"], "default_action": next(iter(acl.get("DefaultAction") or {}), ""),
                "metric": (acl.get("VisibilityConfig") or {}).get("MetricName"), "capacity": acl.get("Capacity"), "rules": rules}
    return aws.cached("waf:acl", 300, load)


def waf_metrics(aws):
    """Hourly allowed/blocked requests for 24 hours, plus blocked per rule."""
    def load():
        acl = web_acl(aws)
        cw = aws.client("cloudwatch", aws.config.waf_region)
        # Dimensions differ between CloudFront (WebACL, Rule) and regional ACLs (Region, WebACL, Rule): discover them.
        metrics = aws.paginate("cloudwatch", "list_metrics", "Metrics", region=aws.config.waf_region, Namespace="AWS/WAFV2",
                               Dimensions=[{"Name": "WebACL", "Value": acl["metric"] or acl["name"]}])
        end = utcnow().replace(minute=0, second=0, microsecond=0) + timedelta(hours=1)
        start = end - timedelta(hours=24)
        queries, labels = [], {}
        for i, m in enumerate(metrics):
            if m["MetricName"] not in ("AllowedRequests", "BlockedRequests"):
                continue
            rule = next((d["Value"] for d in m["Dimensions"] if d["Name"] == "Rule"), None)
            qid = f"m{i}"
            labels[qid] = (m["MetricName"], rule)
            queries.append({"Id": qid, "MetricStat": {"Metric": m, "Period": 3600, "Stat": "Sum"}})
        hours = [start + timedelta(hours=h) for h in range(24)]
        allowed, blocked, by_rule = defaultdict(float), defaultdict(float), Counter()
        for chunk in range(0, len(queries), 400):
            result = cw.get_metric_data(MetricDataQueries=queries[chunk:chunk + 400], StartTime=start, EndTime=end)
            for r in result["MetricDataResults"]:
                metric, rule = labels[r["Id"]]
                for ts, value in zip(r["Timestamps"], r["Values"]):
                    hour = gd.parse_time(ts).replace(minute=0, second=0, microsecond=0)
                    if rule == "ALL":
                        (allowed if metric == "AllowedRequests" else blocked)[hour] += value
                    elif metric == "BlockedRequests" and rule:
                        by_rule[rule] += value
        series = [{"hour": h, "allowed": int(allowed.get(h, 0)), "blocked": int(blocked.get(h, 0))} for h in hours]
        return {"series": series, "allowed": sum(s["allowed"] for s in series), "blocked": sum(s["blocked"] for s in series),
                "by_rule": dict(by_rule)}
    return aws.cached("waf:metrics", 60, load)


def sampled(aws):
    """Blocked requests WAF sampled in the last 3 hours (WAF keeps samples for 3 hours)."""
    def load():
        acl = web_acl(aws)
        waf = aws.client("wafv2", aws.config.waf_region)
        end = utcnow()
        window = {"StartTime": end - timedelta(hours=3), "EndTime": end}
        samples = []
        for rule in acl["rules"]:
            if not rule["metric"]:
                continue
            got = waf.get_sampled_requests(WebAclArn=acl["arn"], RuleMetricName=rule["metric"], Scope=aws.config.waf_scope,
                                           TimeWindow=window, MaxItems=100).get("SampledRequests", [])
            for s in got:
                if s.get("Action") != "BLOCK":
                    continue
                req = s.get("Request", {})
                samples.append({"at": gd.parse_time(s.get("Timestamp")), "ip": req.get("ClientIP"), "country": req.get("Country"),
                                "method": req.get("Method"), "uri": (req.get("URI") or "")[:300], "rule": rule["name"],
                                "inner_rule": s.get("RuleNameWithinRuleGroup")})
        samples.sort(key=lambda s: s["at"] or end, reverse=True)
        ips = Counter((s["ip"], s["country"]) for s in samples)
        top_rule = {}
        for s in samples:
            top_rule.setdefault((s["ip"], s["country"]), Counter())[s["rule"]] += 1
        top = [{"ip": ip, "country": country, "requests": n, "rule": top_rule[(ip, country)].most_common(1)[0][0]}
               for (ip, country), n in ips.most_common(10)]
        return {"samples": samples[:50], "top_ips": top}
    return aws.cached("waf:samples", 60, load)


def cloudfront(aws):
    def load():
        dist_id = aws.config.cloudfront_distribution_id
        if not dist_id:
            raise NotConfigured("Set NT_CLOUDFRONT_DISTRIBUTION_ID.")
        d = aws.client("cloudfront", "us-east-1").get_distribution(Id=dist_id)["Distribution"]
        cfg = d["DistributionConfig"]
        default = cfg.get("DefaultCacheBehavior", {})
        origins = []
        for o in cfg.get("Origins", {}).get("Items", []):
            if o.get("S3OriginConfig") is not None and o.get("OriginAccessControlId"):
                access = f"S3 · Origin Access Control {o['OriginAccessControlId']}"
            elif o.get("S3OriginConfig") is not None:
                access = "S3 · no Origin Access Control"
            else:
                c = o.get("CustomOriginConfig", {})
                access = f"Custom · {c.get('OriginProtocolPolicy')}"
            origins.append({"id": o["Id"], "domain": o["DomainName"], "access": access})
        return {"id": d["Id"], "domain": d["DomainName"], "status": d.get("Status"), "enabled": cfg.get("Enabled"),
                "aliases": cfg.get("Aliases", {}).get("Items", []), "viewer_policy": default.get("ViewerProtocolPolicy"),
                "min_tls": (cfg.get("ViewerCertificate") or {}).get("MinimumProtocolVersion"),
                "web_acl": (cfg.get("WebACLId") or "").split("/")[-2] if cfg.get("WebACLId") else None,
                "http_version": cfg.get("HttpVersion"), "logging": (cfg.get("Logging") or {}).get("Enabled"), "origins": origins}
    return aws.cached("cloudfront", 300, load)
