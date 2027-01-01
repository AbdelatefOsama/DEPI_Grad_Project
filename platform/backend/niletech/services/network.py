"""Network security: VPCs, subnets, route tables, security groups, NACLs, VPN, Transit Gateway, instances."""

from ..aws import tags_of

OPEN = ("0.0.0.0/0", "::/0")
WEB_PORTS = ((80, 80), (443, 443))


def _name(resource, fallback):
    return tags_of(resource).get("Name") or fallback


def _ports(perm):
    proto = perm.get("IpProtocol")
    if proto == "-1":
        return "all", "all", None
    lo, hi = perm.get("FromPort"), perm.get("ToPort")
    label = "all" if lo in (None, -1) else (str(lo) if lo == hi else f"{lo}–{hi}")
    return {"6": "tcp", "17": "udp", "1": "icmp"}.get(str(proto), proto), label, (lo, hi)


def _rules(perms, names):
    out = []
    for perm in perms:
        proto, ports, span = _ports(perm)
        peers = [(r.get("CidrIp"), r.get("Description")) for r in perm.get("IpRanges", [])]
        peers += [(r.get("CidrIpv6"), r.get("Description")) for r in perm.get("Ipv6Ranges", [])]
        peers += [(r.get("PrefixListId"), r.get("Description")) for r in perm.get("PrefixListIds", [])]
        peers += [(names.get(r.get("GroupId"), r.get("GroupId")), r.get("Description")) for r in perm.get("UserIdGroupPairs", [])]
        for peer, note in peers:
            out.append({"proto": proto, "port": ports, "span": span, "peer": peer, "note": note or ""})
    return out


def risk(rule, direction):
    if direction == "inbound" and rule["peer"] in OPEN:
        span = rule["span"]
        if span is None or span[0] in (None, -1) or not any(span[0] >= lo and span[1] <= hi for lo, hi in WEB_PORTS):
            return {"tone": "crit", "text": "Open to the internet"}
    if direction == "outbound" and rule["proto"] == "all" and rule["peer"] in OPEN:
        return {"tone": "warn", "text": "All traffic to anywhere"}
    return None


def overview(aws):
    def load():
        ec2 = aws.client("ec2")
        vpcs = aws.paginate("ec2", "describe_vpcs", "Vpcs")
        subnets = aws.paginate("ec2", "describe_subnets", "Subnets")
        tables = aws.paginate("ec2", "describe_route_tables", "RouteTables")
        flow = {f["ResourceId"] for f in ec2.describe_flow_logs().get("FlowLogs", []) if f.get("FlowLogStatus") == "ACTIVE"}
        peerings = ec2.describe_vpc_peering_connections(Filters=[{"Name": "status-code", "Values": ["active"]}]).get("VpcPeeringConnections", [])
        vpc_names = {v["VpcId"]: _name(v, v["VpcId"]) for v in vpcs}
        rt_by_subnet = {}
        for t in tables:
            for a in t.get("Associations", []):
                if a.get("SubnetId"):
                    rt_by_subnet[a["SubnetId"]] = t["RouteTableId"]
        return {
            "vpcs": [{
                "vpc_id": v["VpcId"], "name": vpc_names[v["VpcId"]], "cidr": v.get("CidrBlock"), "default": v.get("IsDefault"),
                "flow_logs": v["VpcId"] in flow,
                "subnets": sorted([{"subnet_id": s["SubnetId"], "name": _name(s, s["SubnetId"]), "cidr": s.get("CidrBlock"),
                                    "az": s.get("AvailabilityZone"), "public_ip_on_launch": s.get("MapPublicIpOnLaunch"),
                                    "route_table": rt_by_subnet.get(s["SubnetId"])}
                                   for s in subnets if s["VpcId"] == v["VpcId"]], key=lambda s: s["cidr"] or ""),
            } for v in sorted(vpcs, key=lambda v: v.get("CidrBlock") or "")],
            "route_tables": [{
                "route_table_id": t["RouteTableId"], "name": _name(t, t["RouteTableId"]), "vpc": vpc_names.get(t["VpcId"], t["VpcId"]),
                "main": any(a.get("Main") for a in t.get("Associations", [])),
                "routes": [{"destination": r.get("DestinationCidrBlock") or r.get("DestinationPrefixListId") or r.get("DestinationIpv6CidrBlock"),
                            "target": r.get("GatewayId") or r.get("NatGatewayId") or r.get("TransitGatewayId") or r.get("VpcPeeringConnectionId")
                            or r.get("NetworkInterfaceId") or r.get("InstanceId") or "local", "state": r.get("State")} for r in t.get("Routes", [])],
            } for t in tables],
            "peerings": [{"id": p["VpcPeeringConnectionId"],
                          "requester": vpc_names.get(p["RequesterVpcInfo"]["VpcId"], p["RequesterVpcInfo"]["VpcId"]),
                          "accepter": vpc_names.get(p["AccepterVpcInfo"]["VpcId"], p["AccepterVpcInfo"]["VpcId"])} for p in peerings],
        }
    return aws.cached("net:overview", 60, load)


def security_groups(aws):
    def load():
        groups = aws.paginate("ec2", "describe_security_groups", "SecurityGroups")
        vpcs = {v["VpcId"]: _name(v, v["VpcId"]) for v in aws.paginate("ec2", "describe_vpcs", "Vpcs")}
        enis = aws.paginate("ec2", "describe_network_interfaces", "NetworkInterfaces")
        usage = {}
        for eni in enis:
            for g in eni.get("Groups", []):
                usage[g["GroupId"]] = usage.get(g["GroupId"], 0) + 1
        names = {g["GroupId"]: g["GroupName"] for g in groups}
        out = []
        for g in groups:
            inbound = _rules(g.get("IpPermissions", []), names)
            outbound = _rules(g.get("IpPermissionsEgress", []), names)
            for r in inbound:
                r["risk"] = risk(r, "inbound")
            for r in outbound:
                r["risk"] = risk(r, "outbound")
            out.append({"sg_id": g["GroupId"], "name": g["GroupName"], "description": g.get("Description"),
                        "vpc": vpcs.get(g.get("VpcId"), g.get("VpcId")), "attached": usage.get(g["GroupId"], 0),
                        "inbound": inbound, "outbound": outbound})
        return sorted(out, key=lambda g: (g["vpc"] or "", g["name"]))
    return aws.cached("net:sgs", 60, load)


def nacls(aws):
    def load():
        acls = aws.paginate("ec2", "describe_network_acls", "NetworkAcls")
        subnets = {s["SubnetId"]: _name(s, s["SubnetId"]) for s in aws.paginate("ec2", "describe_subnets", "Subnets")}
        vpcs = {v["VpcId"]: _name(v, v["VpcId"]) for v in aws.paginate("ec2", "describe_vpcs", "Vpcs")}
        out = []
        for acl in acls:
            entries = []
            for e in sorted(acl.get("Entries", []), key=lambda e: (e.get("Egress"), e.get("RuleNumber"))):
                rng = e.get("PortRange")
                proto = {"-1": "all", "6": "tcp", "17": "udp", "1": "icmp"}.get(str(e.get("Protocol")), e.get("Protocol"))
                entries.append({"no": "*" if e.get("RuleNumber") == 32767 else e.get("RuleNumber"), "dir": "out" if e.get("Egress") else "in",
                                "proto": proto, "ports": "all" if not rng else (str(rng["From"]) if rng["From"] == rng["To"] else f"{rng['From']}–{rng['To']}"),
                                "peer": e.get("CidrBlock") or e.get("Ipv6CidrBlock"), "action": e.get("RuleAction")})
            out.append({"nacl_id": acl["NetworkAclId"], "name": _name(acl, acl["NetworkAclId"]), "vpc": vpcs.get(acl["VpcId"], acl["VpcId"]),
                        "default": acl.get("IsDefault"), "subnets": [subnets.get(a["SubnetId"], a["SubnetId"]) for a in acl.get("Associations", [])],
                        "entries": entries})
        return sorted(out, key=lambda n: (n["vpc"], n["default"], n["name"]))
    return aws.cached("net:nacls", 60, load)


def hybrid(aws):
    def load():
        ec2 = aws.client("ec2")
        vpns = [v for v in ec2.describe_vpn_connections().get("VpnConnections", []) if v.get("State") != "deleted"]
        cgws = {c["CustomerGatewayId"]: c for c in ec2.describe_customer_gateways().get("CustomerGateways", [])}
        tgws = ec2.describe_transit_gateways().get("TransitGateways", [])
        attachments = {a["TransitGatewayAttachmentId"]: a for a in aws.paginate("ec2", "describe_transit_gateway_attachments", "TransitGatewayAttachments")}
        vpcs = {v["VpcId"]: _name(v, v["VpcId"]) for v in aws.paginate("ec2", "describe_vpcs", "Vpcs")}

        def attachment_label(att_id):
            a = attachments.get(att_id, {})
            if a.get("ResourceType") == "vpc":
                return vpcs.get(a.get("ResourceId"), a.get("ResourceId"))
            return f"{a.get('ResourceType', 'attachment')} {a.get('ResourceId', att_id)}"

        tables = []
        for t in aws.paginate("ec2", "describe_transit_gateway_route_tables", "TransitGatewayRouteTables"):
            rt_id = t["TransitGatewayRouteTableId"]
            assoc = ec2.get_transit_gateway_route_table_associations(TransitGatewayRouteTableId=rt_id).get("Associations", [])
            props = ec2.get_transit_gateway_route_table_propagations(TransitGatewayRouteTableId=rt_id).get("TransitGatewayRouteTablePropagations", [])
            tables.append({"route_table_id": rt_id, "name": _name(t, rt_id), "tgw_id": t["TransitGatewayId"],
                           "associations": [attachment_label(a["TransitGatewayAttachmentId"]) for a in assoc],
                           "propagations": [attachment_label(p["TransitGatewayAttachmentId"]) for p in props if p.get("State") == "enabled"]})
        return {
            "vpn": [{
                "vpn_id": v["VpnConnectionId"], "name": _name(v, v["VpnConnectionId"]), "state": v.get("State"),
                "customer_gateway": (cgws.get(v.get("CustomerGatewayId")) or {}).get("IpAddress"), "customer_gateway_id": v.get("CustomerGatewayId"),
                "attached_to": v.get("TransitGatewayId") or v.get("VpnGatewayId"), "static_routes": (v.get("Options") or {}).get("StaticRoutesOnly"),
                "routes": [r.get("DestinationCidrBlock") for r in v.get("Routes", [])],
                "tunnels": [{"outside_ip": t.get("OutsideIpAddress"), "status": t.get("Status"), "since": t.get("LastStatusChange"),
                             "detail": t.get("StatusMessage"), "accepted_routes": t.get("AcceptedRouteCount")} for t in v.get("VgwTelemetry", [])],
            } for v in vpns],
            "transit_gateways": [{"tgw_id": t["TransitGatewayId"], "name": _name(t, t["TransitGatewayId"]), "state": t.get("State")} for t in tgws],
            "tgw_route_tables": tables,
            # Where AWS VPN / Transit Gateway aren't available (free-plan accounts): self-managed IPsec and peering.
            "ipsec_routers": [{
                "instance_id": i["InstanceId"], "name": _name(i, i["InstanceId"]), "state": (i.get("State") or {}).get("Name"),
                "vpc": vpcs.get(i.get("VpcId"), i.get("VpcId")), "private_ip": i.get("PrivateIpAddress"), "public_ip": i.get("PublicIpAddress"),
            } for r in ec2.describe_instances(Filters=[{"Name": "tag:Role", "Values": ["vpn-gateway"]},
                                                      {"Name": "instance-state-name", "Values": ["pending", "running", "stopping", "stopped"]}]).get("Reservations", [])
              for i in r["Instances"]],
            "peerings": [{
                "peering_id": pc["VpcPeeringConnectionId"], "name": _name(pc, pc["VpcPeeringConnectionId"]),
                "requester": vpcs.get((pc.get("RequesterVpcInfo") or {}).get("VpcId"), (pc.get("RequesterVpcInfo") or {}).get("VpcId")),
                "requester_cidr": (pc.get("RequesterVpcInfo") or {}).get("CidrBlock"),
                "accepter": vpcs.get((pc.get("AccepterVpcInfo") or {}).get("VpcId"), (pc.get("AccepterVpcInfo") or {}).get("VpcId")),
                "accepter_cidr": (pc.get("AccepterVpcInfo") or {}).get("CidrBlock"),
                "status": (pc.get("Status") or {}).get("Code"),
            } for pc in ec2.describe_vpc_peering_connections().get("VpcPeeringConnections", [])
              if (pc.get("Status") or {}).get("Code") not in ("deleted", "rejected", "failed", "expired")],
        }
    return aws.cached("net:hybrid", 60, load)


def instances(aws):
    def load():
        subnets = {s["SubnetId"]: _name(s, s["SubnetId"]) for s in aws.paginate("ec2", "describe_subnets", "Subnets")}
        vpcs = {v["VpcId"]: _name(v, v["VpcId"]) for v in aws.paginate("ec2", "describe_vpcs", "Vpcs")}
        out = []
        for res in aws.paginate("ec2", "describe_instances", "Reservations"):
            for i in res.get("Instances", []):
                if i.get("State", {}).get("Name") == "terminated":
                    continue
                tags = tags_of(i)
                out.append({"instance_id": i["InstanceId"], "name": tags.get("Name"), "type": i.get("InstanceType"),
                            "state": i.get("State", {}).get("Name"), "vpc": vpcs.get(i.get("VpcId"), i.get("VpcId")),
                            "subnet": subnets.get(i.get("SubnetId"), i.get("SubnetId")), "private_ip": i.get("PrivateIpAddress"),
                            "public_ip": i.get("PublicIpAddress"), "security_groups": [g.get("GroupName") for g in i.get("SecurityGroups", [])],
                            "imdsv2": (i.get("MetadataOptions") or {}).get("HttpTokens") == "required",
                            "excluded": tags.get("IR-Exclude") == "true", "quarantined": tags.get("Compromised") == "true",
                            "drill": tags.get(aws.config.drill_tag) == "true"})
        return sorted(out, key=lambda x: (x["vpc"] or "", x["name"] or x["instance_id"]))
    return aws.cached("net:instances", 60, load)


def set_exclude(aws, instance_id, excluded):
    ec2 = aws.client("ec2")
    if excluded:
        ec2.create_tags(Resources=[instance_id], Tags=[{"Key": "IR-Exclude", "Value": "true"}])
    else:
        ec2.delete_tags(Resources=[instance_id], Tags=[{"Key": "IR-Exclude"}])
    aws.invalidate("net:instances")
    aws.invalidate("ec2:tagged:")
