#!/usr/bin/env bash
# NileTech edge tests (CloudFront + WAF) - run in AWS CloudShell after CloudFront is deployed.
#   bash niletech-edge-tests.sh
# N2, N3, E1, E2, E4, then E3 last (the rate test blocks this CloudShell's IP for a few minutes).
# Report: ~/niletech-edge-report.txt
set -uo pipefail
export AWS_PAGER=""
REPORT=~/niletech-edge-report.txt; : > "$REPORT"; RESULTS=()
say() { printf '%s\n' "$*" | tee -a "$REPORT"; }
rec() { RESULTS+=("$(printf '%-4s %-5s %s' "$1" "$2" "$3")"); say "  => $1 $2  $3"; say ""; }
hdr() { say "------------------------------------------------------------"; say "$1"; }
code() { curl -s -m 15 -o /dev/null -w '%{http_code}' "$1"; }

ACCT=$(aws sts get-caller-identity --query Account --output text) || { echo "No AWS credentials"; exit 1; }
say "NileTech edge tests - account $ACCT - $(date -u '+%Y-%m-%d %H:%M UTC')"
read -r DOMAIN STATUS <<<"$(aws cloudfront list-distributions \
  --query "DistributionList.Items[?starts_with(Comment, 'NileTech website')] | [0].[DomainName,Status]" --output text 2>/dev/null)"
if [ -z "${DOMAIN:-}" ] || [ "$DOMAIN" = None ]; then say "No NileTech CloudFront distribution found: run terraform apply first."; exit 1; fi
URL="https://$DOMAIN"
say "distribution: $URL  status: $STATUS"
[ "$STATUS" = Deployed ] || say "  (status is $STATUS: wait until it shows Deployed for reliable results)"

hdr "N2  website through CloudFront: static page and /app/"
c1=$(code "$URL/"); c2=$(code "$URL/app/")
t1=$(curl -s -m 15 "$URL/" | grep -o '<title>[^<]*' | head -1 | cut -c8-); say "  /      -> HTTP $c1  title: $t1"
t2=$(curl -s -m 15 "$URL/app/" | grep -o '<title>[^<]*' | head -1 | cut -c8-); say "  /app/  -> HTTP $c2  title: $t2"
[ "$c1" = 200 ] && [ "$c2" = 200 ] && rec N2 PASS "static site and /app/ served through CloudFront" || rec N2 FAIL "expected 200/200, got $c1/$c2"

hdr "N3  S3 bucket readable only by CloudFront"
c=$(code "https://niletech-static-$ACCT.s3.eu-north-1.amazonaws.com/index.html"); say "  direct S3 -> HTTP $c"
[ "$c" = 403 ] && rec N3 PASS "direct S3 access refused (403), OAC only" || rec N3 FAIL "expected 403, got $c"

hdr "E1  SQL injection blocked by AWS WAF"
c=$(code "$URL/?id=1%27%20OR%201=1--"); say "  ?id=1' OR 1=1-- -> HTTP $c"
[ "$c" = 403 ] && rec E1 PASS "SQLi request blocked (403)" || rec E1 FAIL "expected 403, got $c"

hdr "E2  cross-site scripting blocked by AWS WAF"
c=$(code "$URL/?q=%3Cscript%3Ealert(1)%3C/script%3E"); say "  ?q=<script>alert(1)</script> -> HTTP $c"
[ "$c" = 403 ] && rec E2 PASS "XSS request blocked (403)" || rec E2 FAIL "expected 403, got $c"

hdr "E4  WAF logs record the blocked requests (us-east-1, aws-waf-logs-niletech)"
start=$(( ($(date +%s) - 1800) * 1000 )); found=""
for _ in $(seq 1 20); do
  found=$(aws logs filter-log-events --region us-east-1 --log-group-name aws-waf-logs-niletech --start-time $start \
          --filter-pattern '{ $.action = "BLOCK" }' --query 'events[].message' --output json 2>/dev/null \
          | jq -r '.[] | fromjson | .terminatingRuleId' 2>/dev/null | sort | uniq -c)
  [ -n "$found" ] && break; sleep 15
done
say "${found:-  no BLOCK entries yet}"
[ -n "$found" ] && rec E4 PASS "blocked requests logged with their rule" || rec E4 FAIL "no BLOCK entries within 5 min"

hdr "E3  rate limit: 1500 requests in parallel (blocks this CloudShell IP for a few minutes)"
seq 1 1500 | xargs -P 25 -I{} curl -s -m 10 -o /dev/null -w '%{http_code}\n' "$URL/" > /tmp/e3.txt
sort /tmp/e3.txt | uniq -c | tee -a "$REPORT"
if ! grep -q 403 /tmp/e3.txt; then say "  waiting 60 s for the rate rule, then 50 more requests..."; sleep 60
  for _ in $(seq 1 50); do code "$URL/"; echo; done | sort | uniq -c | tee -a "$REPORT" | grep -q 403 && hit=1; fi
if grep -q 403 /tmp/e3.txt || [ "${hit:-0}" = 1 ]; then rec E3 PASS "rate rule RateLimitPerIP returned 403 after the burst"
else rec E3 FAIL "no 403 after 1550 requests"; fi

say ""; say "==================== SUMMARY ===================="
printf '%s\n' "${RESULTS[@]}" | tee -a "$REPORT"
say "PASS $(printf '%s\n' "${RESULTS[@]}" | grep -c ' PASS ')  FAIL $(printf '%s\n' "${RESULTS[@]}" | grep -c ' FAIL ')"
say "P3 by hand: platform -> Edge security shows the WAF rules and these blocked requests."
say "Report saved: $REPORT  (CloudShell: Actions -> Download file)"
