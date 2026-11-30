-- Accepted traffic to ports other than the expected ones (80, 443, 3306, 8080, 53, 123, ephemeral) (UC-06)
SELECT dstaddr, dstport, protocol, count(*) AS flows
FROM niletech_logs.vpc_flow_logs
WHERE day >= date_format(current_date - interval '1' day, '%Y/%m/%d')
  AND action = 'ACCEPT'
  AND dstport NOT IN (80, 443, 3306, 8080, 53, 123)
  AND dstport < 1024
GROUP BY dstaddr, dstport, protocol
ORDER BY flows DESC
LIMIT 100;
