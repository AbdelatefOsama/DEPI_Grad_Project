-- Rejected network flows in the last 24 hours, most frequent first (UC-06)
SELECT srcaddr, dstaddr, dstport, protocol, count(*) AS flows, sum(packets) AS packets
FROM niletech_logs.vpc_flow_logs
WHERE day >= date_format(current_date - interval '1' day, '%Y/%m/%d')
  AND action = 'REJECT'
GROUP BY srcaddr, dstaddr, dstport, protocol
ORDER BY flows DESC
LIMIT 100;
