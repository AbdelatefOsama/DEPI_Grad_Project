#!/usr/bin/env bash
# NileTech validation tests - run in AWS CloudShell (any region).
#
#   bash niletech-tests.sh          read-only checks + T2 (port-scan finding, no isolation)
#   bash niletech-tests.sh drill    also T1/D3: mining-pool connection from niletech-drill-target
#                                   -> finding -> automatic isolation of the drill instance
#                                   (roll it back afterwards: platform -> Incidents -> Rollback = D4)
#
# Uses your console credentials (CloudShell). Nothing is deleted. Tests run on the instances with
# SSM Run Command and print PASS / FAIL with the evidence. Report: ~/niletech-test-report.txt
set -uo pipefail

R=eu-north-1
MODE=${1:-safe}
REPORT=~/niletech-test-report.txt
RESULTS=()
export AWS_PAGER=""

say()  { printf '%s\n' "$*" | tee -a "$REPORT"; }
rec()  { RESULTS+=("$(printf '%-4s %-5s %s' "$1" "$2" "$3")"); say "  => $1 $2  $3"; say ""; }
hdr()  { say "------------------------------------------------------------"; say "$1"; }

: > "$REPORT"
ACCT=$(aws sts get-caller-identity --query Account --output text) || { echo "No AWS credentials"; exit 1; }
say "NileTech validation tests - account $ACCT - region $R - $(date -u '+%Y-%m-%d %H:%M UTC') - mode $MODE"

iid()  { aws ec2 describe-instances --region $R --filters "Name=tag:Name,Values=$1" "Name=instance-state-name,Values=running" \
           --query 'Reservations[].Instances[0].InstanceId' --output text 2>/dev/null | awk '{print $1}' | grep -v None; }
ipof() { aws ec2 describe-instances --region $R --instance-ids "$1" --query 'Reservations[0].Instances[0].PrivateIpAddress' --output text; }

# run_on <instance-id> <shell command>  -> prints output, last line "__RC=<code>"
run_on() {
  local id=$1 cmd=$2 cid st
  cid=$(aws ssm send-command --region $R --instance-ids "$id" --document-name AWS-RunShellScript \
        --parameters "$(jq -nc --arg c "$cmd" '{commands:[$c]}')" --timeout-seconds 120 \
        --query Command.CommandId --output text 2>&1) || { echo "send-command failed: $cid"; echo "__RC=255"; return; }
  for _ in $(seq 1 60); do
    sleep 3
    st=$(aws ssm get-command-invocation --region $R --command-id "$cid" --instance-id "$id" \
         --query Status --output text 2>/dev/null)
    case "$st" in Pending|InProgress|Delayed|"") continue ;; *) break ;; esac
  done
  aws ssm get-command-invocation --region $R --command-id "$cid" --instance-id "$id" \
    --query '[StandardOutputContent,StandardErrorContent]' --output text 2>/dev/null
  echo "__RC=$(aws ssm get-command-invocation --region $R --command-id "$cid" --instance-id "$id" --query ResponseCode --output text 2>/dev/null)"
}

# ---------------------------------------------------------------- discover
hdr "Discovering resources"
APP=$(iid niletech-app-1); LEGACY=$(iid onprem-legacy-server); PARTNER=$(iid partner-client)
API=$(iid shared-internal-api); CGW=$(iid onprem-strongswan-cgw); DRILL=$(iid niletech-drill-target)
APP_IP=$([ -n "$APP" ] && ipof "$APP"); API_IP=$([ -n "$API" ] && ipof "$API"); LEGACY_IP=$([ -n "$LEGACY" ] && ipof "$LEGACY")
PL_DNS=$(aws ec2 describe-vpc-endpoints --region $R --filters Name=tag:Name,Values=partner-to-internal-api \
          --query 'VpcEndpoints[0].DnsEntries[0].DnsName' --output text 2>/dev/null | grep -v None)
ALB_DNS=$(aws elbv2 describe-load-balancers --region $R --names niletech-alb --query 'LoadBalancers[0].DNSName' --output text 2>/dev/null)
BUCKET="niletech-central-logs-$ACCT"
say "app=$APP ($APP_IP)  shared-api=$API ($API_IP)  legacy=$LEGACY ($LEGACY_IP)"
say "partner=$PARTNER  strongswan-cgw=$CGW  drill=$DRILL"
say "privatelink=$PL_DNS  alb=$ALB_DNS"

need() { [ -n "$1" ] || { rec "$2" SKIP "$3 not found"; return 1; }; }

# ---------------------------------------------------------------- network
hdr "N1  ALB refuses direct access (only CloudFront may use it)"
if need "$ALB_DNS" N1 "ALB"; then
  c=$(curl -s -m 10 -o /dev/null -w '%{http_code}' "http://$ALB_DNS/app/"); say "  HTTP $c"
  case "$c" in
    000) rec N1 PASS "direct connection dropped: alb-sg only admits the CloudFront origin-facing prefix list" ;;
    403) rec N1 PASS "direct request refused by the listener rule (403)" ;;
    *)   rec N1 FAIL "ALB answered a direct request with HTTP $c" ;;
  esac
fi

hdr "N4  workload -> VPC peering -> shared internal API"
if need "$APP" N4 "niletech-app-1"; then
  o=$(run_on "$APP" "curl -s -m 8 -w '\nHTTP=%{http_code}' http://$API_IP:8080/"); say "$o" | head -8
  grep -q 'HTTP=200' <<<"$o" && rec N4 PASS "app-1 reached shared API $API_IP:8080" || rec N4 FAIL "no answer from shared API"
fi

hdr "N5  workload -> strongSwan IPsec -> on-prem legacy server"
if need "$APP" N5 "niletech-app-1"; then
  o=$(run_on "$APP" "curl -s -m 8 -o /dev/null -w 'HTTP=%{http_code}\n' http://$LEGACY_IP/; ping -c3 -W2 $LEGACY_IP | tail -2"); say "$o"
  if grep -q 'HTTP=200' <<<"$o"; then rec N5 PASS "legacy page over the tunnel ($(grep -o '[0-9]* received' <<<"$o" || echo 'ping n/a'))"
  else rec N5 FAIL "legacy server not reachable over the tunnel"; fi
fi

hdr "N6  on-prem cannot reach shared services (segmentation)"
if need "$LEGACY" N6 "onprem-legacy-server"; then
  o=$(run_on "$LEGACY" "curl -s -m 5 -o /dev/null -w 'HTTP=%{http_code}\n' http://$API_IP:8080/; echo curl_rc=\$?"); say "$o"
  grep -q 'HTTP=000' <<<"$o" && rec N6 PASS "timed out as expected" || rec N6 FAIL "on-prem reached the shared API"
fi

hdr "N7  IPsec tunnel up (strongSwan)"
if need "$CGW" N7 "onprem-strongswan-cgw"; then
  o=$(run_on "$CGW" "ipsec statusall 2>/dev/null | grep -E 'ESTABLISHED|INSTALLED' || swanctl --list-sas 2>/dev/null | head -20"); say "$o"
  if grep -q ESTABLISHED <<<"$o" && grep -q INSTALLED <<<"$o"; then rec N7 PASS "IKE SA ESTABLISHED, child SA INSTALLED"
  else rec N7 FAIL "tunnel not established"; fi
fi

hdr "N8  partner -> PrivateLink -> internal API"
if need "$PARTNER" N8 "partner-client" && need "$PL_DNS" N8 "PrivateLink endpoint"; then
  o=$(run_on "$PARTNER" "curl -s -m 8 -w '\nHTTP=%{http_code}' http://$PL_DNS/"); say "$o" | head -8
  grep -q 'HTTP=200' <<<"$o" && rec N8 PASS "internal API answered through PrivateLink" || rec N8 FAIL "no answer through PrivateLink"
fi

hdr "N9  partner -> peering -> shared API"
if need "$PARTNER" N9 "partner-client"; then
  o=$(run_on "$PARTNER" "ping -c3 -W2 $API_IP | tail -2; curl -s -m 5 -o /dev/null -w 'HTTP=%{http_code}\n' http://$API_IP:8080/"); say "$o"
  if grep -qE ' [1-3] received' <<<"$o" || grep -q 'HTTP=200' <<<"$o"; then rec N9 PASS "shared API reachable over peering"
  else rec N9 FAIL "shared API not reachable from partner"; fi
fi

hdr "N10 partner cannot reach the workload VPC"
if need "$PARTNER" N10 "partner-client"; then
  o=$(run_on "$PARTNER" "curl -s -m 5 -o /dev/null -w 'HTTP=%{http_code}\n' http://$APP_IP/; echo curl_rc=\$?"); say "$o"
  grep -q 'HTTP=000' <<<"$o" && rec N10 PASS "timed out as expected (non-transitive peering)" || rec N10 FAIL "partner reached the workload"
fi

hdr "N11 no public IPs in the workload VPC, no SG open on 22/3389"
if need "$APP" N11 "niletech-app-1"; then
  VPC=$(aws ec2 describe-instances --region $R --instance-ids "$APP" --query 'Reservations[0].Instances[0].VpcId' --output text)
  pub=$(aws ec2 describe-instances --region $R --filters Name=vpc-id,Values=$VPC Name=instance-state-name,Values=running \
        --query 'Reservations[].Instances[?PublicIpAddress!=null && !(Tags[?Key==`Role` && Value==`vpn-gateway`])].InstanceId' --output text)
  gw=$(aws ec2 describe-instances --region $R --filters Name=vpc-id,Values=$VPC Name=tag:Role,Values=vpn-gateway Name=instance-state-name,Values=running \
        --query 'Reservations[].Instances[].[InstanceId,PublicIpAddress]' --output text)
  [ -n "$gw" ] && say "  expected exception: strongSwan VPN gateway $gw (public IP needed to terminate IPsec; its SG admits IPsec only from the data-centre router /32)"
  open=$(aws ec2 describe-security-groups --region $R \
        --query 'SecurityGroups[].IpPermissions[?(FromPort<=`22` && ToPort>=`22`) || (FromPort<=`3389` && ToPort>=`3389`) || IpProtocol==`-1`][].IpRanges[?CidrIp==`0.0.0.0/0`][]' --output text)
  say "  public IPs in $VPC: ${pub:-none}   SG rules 0.0.0.0/0 on 22/3389/all: ${open:-none}"
  [ -z "$pub" ] && [ -z "$open" ] && rec N11 PASS "no public IP, no admin port open to the internet" || rec N11 FAIL "public IP or open admin port found"
fi

# ---------------------------------------------------------------- logging
hdr "L1  central log bucket has CloudTrail + flow logs, KMS-encrypted"
o=$(aws s3 ls "s3://$BUCKET/AWSLogs/$ACCT/" 2>&1); say "$o"
k=$(aws s3api list-objects-v2 --bucket "$BUCKET" --prefix "AWSLogs/$ACCT/CloudTrail/" --max-items 1 --query 'Contents[0].Key' --output text 2>/dev/null | head -1)
enc=$([ -n "$k" ] && [ "$k" != None ] && aws s3api head-object --bucket "$BUCKET" --key "$k" --query ServerSideEncryption --output text 2>/dev/null)
say "  sample object encryption: $enc"
if grep -q CloudTrail <<<"$o" && grep -q vpcflowlogs <<<"$o" && [ "$enc" = aws:kms ]; then rec L1 PASS "CloudTrail/ + vpcflowlogs/, SSE-KMS"
else rec L1 FAIL "folders or KMS encryption missing"; fi

athena() {  # athena <test> <saved query name>
  local qid qs st rows
  qid=$(aws athena list-named-queries --region $R --query 'NamedQueryIds' --output text | tr '\t' '\n' | while read -r q; do
          n=$(aws athena get-named-query --region $R --named-query-id "$q" --query 'NamedQuery.Name' --output text); [ "$n" = "$2" ] && echo "$q"; done | head -1)
  [ -n "$qid" ] || { rec "$1" FAIL "saved query $2 not found"; return; }
  qs=$(aws athena get-named-query --region $R --named-query-id "$qid" --query 'NamedQuery.QueryString' --output text)
  ex=$(aws athena start-query-execution --region $R --work-group primary --query-string "$qs" \
       --result-configuration "OutputLocation=s3://$BUCKET/athena-results/" --query QueryExecutionId --output text 2>&1)
  for _ in $(seq 1 40); do sleep 3
    st=$(aws athena get-query-execution --region $R --query-execution-id "$ex" --query 'QueryExecution.Status.State' --output text 2>/dev/null)
    [[ "$st" =~ SUCCEEDED|FAILED|CANCELLED ]] && break; done
  if [ "$st" = SUCCEEDED ]; then
    rows=$(aws athena get-query-results --region $R --query-execution-id "$ex" --query 'length(ResultSet.Rows)' --output text)
    aws athena get-query-results --region $R --query-execution-id "$ex" --query 'ResultSet.Rows[0:6].Data[].VarCharValue' --output text 2>/dev/null | head -6 | tee -a "$REPORT"
    [ "${rows:-0}" -gt 1 ] && rec "$1" PASS "$2: $((rows-1)) rows" || rec "$1" FAIL "$2 ran but returned no rows"
  else
    say "  $(aws athena get-query-execution --region $R --query-execution-id "$ex" --query 'QueryExecution.Status.StateChangeReason' --output text 2>/dev/null)"
    rec "$1" FAIL "$2: $st"
  fi
}
hdr "L2  Athena rejected-flows-last-24h"; athena L2 rejected-flows-last-24h
hdr "L3  Athena security-group-changes-last-7d"; athena L3 security-group-changes-last-7d

hdr "L4  log bucket policy denies deleting / tampering with logs"
p=$(aws s3api get-bucket-policy --bucket "$BUCKET" --query Policy --output text 2>/dev/null)
grep -q DenyLogTamperingExceptAdmins <<<"$p" && rec L4 PASS "bucket policy statement DenyLogTamperingExceptAdmins present" || rec L4 FAIL "deny-delete statement missing"

hdr "L5  CloudTrail log file integrity"
TRAIL=$(aws cloudtrail describe-trails --region $R --query "trailList[?Name=='niletech-trail'].TrailARN" --output text)
start=$(date -u -d '-6 hours' '+%Y-%m-%dT%H:%M:%SZ')
o=$(aws cloudtrail validate-logs --region $R --trail-arn "$TRAIL" --start-time "$start" 2>&1 | tail -4); say "$o"
if grep -q 'digest files valid' <<<"$o" && ! grep -q INVALID <<<"$o"; then rec L5 PASS "digest and log files valid"
else rec L5 FAIL "validation did not pass"; fi

# ---------------------------------------------------------------- detection
finding() {  # finding <type> <instance> <max seconds>  -> prints seconds waited, or nothing
  local t=0
  while [ $t -le "$3" ]; do
    n=$(aws dynamodb scan --region $R --table-name niletech-findings \
        --filter-expression '#t = :t AND InstanceId = :i' --expression-attribute-names '{"#t":"Type"}' \
        --expression-attribute-values "{\":t\":{\"S\":\"$1\"},\":i\":{\"S\":\"$2\"}}" --query Count --output text 2>/dev/null)
    [ "${n:-0}" -gt 0 ] && { echo $t; return; }
    sleep 15; t=$((t+15))
  done
}
sgs() { aws ec2 describe-instances --region $R --instance-ids "$1" --query 'Reservations[0].Instances[0].SecurityGroups[].GroupName' --output text; }

hdr "T2  port scan from niletech-drill-target -> Recon:EC2/Portscan (finding only, no isolation)"
not_isolated() { if grep -q quarantine <<<"$(sgs "$1")"; then rec "$2" SKIP "drill instance is still isolated from an earlier drill: roll it back in the platform (D4), then re-run"; return 1; fi; }
if need "$DRILL" T2 "niletech-drill-target" && not_isolated "$DRILL" T2; then
  run_on "$DRILL" "for p in \$(seq 1 40); do timeout 1 bash -c \"echo > /dev/tcp/$APP_IP/\$p\" 2>/dev/null; done; echo scan-done" | head -2 | tee -a "$REPORT"
  say "  waiting for the threat detector (up to 6 min)..."
  w=$(finding "Recon:EC2/Portscan" "$DRILL" 360)
  if [ -n "$w" ]; then s=$(sgs "$DRILL"); say "  security groups now: $s"
    grep -q quarantine <<<"$s" && rec T2 FAIL "finding raised but the instance was isolated (severity 5 should not isolate)" \
                               || rec T2 PASS "Recon:EC2/Portscan after ~${w}s, instance not isolated"
  else rec T2 FAIL "no Portscan finding within 6 min"; fi
fi

if [ "$MODE" = drill ] && need "$DRILL" T1 "niletech-drill-target" && not_isolated "$DRILL" T1; then
  hdr "T1/D3  mining-pool connection -> CryptoCurrency:EC2/BitcoinTool.B -> automatic isolation"
  t0=$(date +%s)
  run_on "$DRILL" "curl -s -m 3 http://45.76.12.34:3333/; echo attempt-done" | head -2 | tee -a "$REPORT"
  w=$(finding "CryptoCurrency:EC2/BitcoinTool.B" "$DRILL" 420)
  if [ -n "$w" ]; then
    for _ in $(seq 1 24); do grep -q quarantine <<<"$(sgs "$DRILL")" && break; sleep 5; done
    t1=$(date +%s); s=$(sgs "$DRILL")
    tag=$(aws ec2 describe-tags --region $R --filters Name=resource-id,Values=$DRILL Name=key,Values=Compromised --query 'Tags[0].Value' --output text)
    snap=$(aws ec2 describe-snapshots --region $R --owner-ids self --filters Name=tag-key,Values=IR-Finding --query 'length(Snapshots)' --output text)
    say "  finding after ~${w}s; security groups: $s; Compromised=$tag; IR snapshots: $snap; total $((t1-t0))s"
    if [ "$s" = quarantine-sg ] && [ "$tag" = true ]; then rec T1 PASS "finding ~${w}s, isolated (quarantine-sg, Compromised=true, $snap snapshot(s)) in $((t1-t0))s total"
    else rec T1 FAIL "finding raised but isolation incomplete"; fi
    say "  NEXT (D4): platform -> Incidents -> this incident -> Rollback, to restore the drill instance."
  else rec T1 FAIL "no BitcoinTool finding within 7 min"; fi
fi

hdr "T4  threat-detector logs one JSON line per finding"
n=$(aws logs filter-log-events --region $R --log-group-name /aws/lambda/threat-detector \
     --start-time $(( ($(date +%s) - 86400) * 1000 )) --filter-pattern '"\"step\": \"finding\""' --query 'events[].eventId' --output text 2>/dev/null | wc -w)
[ "${n:-0}" -gt 0 ] && rec T4 PASS "$n finding log line(s) in the last 24 h" || rec T4 FAIL "no finding lines in /aws/lambda/threat-detector"

hdr "Alarms currently in ALARM (information)"
aws cloudwatch describe-alarms --region $R --state-value ALARM --query 'MetricAlarms[].AlarmName' --output text | tr '\t' '\n' | sed 's/^/  /' | tee -a "$REPORT"

# ---------------------------------------------------------------- summary
say ""; say "==================== SUMMARY ===================="
printf '%s\n' "${RESULTS[@]}" | tee -a "$REPORT"
say "PASS $(printf '%s\n' "${RESULTS[@]}" | grep -c ' PASS ')  FAIL $(printf '%s\n' "${RESULTS[@]}" | grep -c ' FAIL ')  SKIP $(printf '%s\n' "${RESULTS[@]}" | grep -c ' SKIP ')"
say "Not covered here: N2, N3, E1-E4, P3 (CloudFront still blocked by AWS); N12 (no Client VPN);"
say "D1, D2, D4, D6, P1, P2 are done in the platform / console by hand."
say "Report saved: $REPORT  (CloudShell: Actions -> Download file)"
