-- API calls refused with AccessDenied or UnauthorizedOperation in the last 24 hours (UC-09, UC-10)
SELECT eventtime, useridentity.arn AS who, eventsource, eventname, errorcode, sourceipaddress
FROM niletech_logs.cloudtrail_logs
WHERE day >= date_format(current_date - interval '1' day, '%Y/%m/%d')
  AND (errorcode LIKE '%UnauthorizedOperation' OR errorcode LIKE 'AccessDenied%')
ORDER BY eventtime DESC
LIMIT 200;
