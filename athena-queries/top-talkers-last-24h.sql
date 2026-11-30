-- Source addresses that sent the most bytes in the last 24 hours (UC-06)
SELECT srcaddr, sum(bytes) AS bytes, count(DISTINCT dstaddr) AS destinations
FROM niletech_logs.vpc_flow_logs
WHERE day >= date_format(current_date - interval '1' day, '%Y/%m/%d')
GROUP BY srcaddr
ORDER BY bytes DESC
LIMIT 25;
