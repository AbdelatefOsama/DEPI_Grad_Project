-- Everything CloudTrail recorded about one instance in the last 7 days; replace i-xxxxxxxx (UC-08)
SELECT eventtime, eventname, useridentity.arn AS who, sourceipaddress, errorcode
FROM niletech_logs.cloudtrail_logs
WHERE day >= date_format(current_date - interval '7' day, '%Y/%m/%d')
  AND (requestparameters LIKE '%i-xxxxxxxx%' OR responseelements LIKE '%i-xxxxxxxx%')
ORDER BY eventtime;
