-- Console sign-ins in the last 7 days, with MFA use and result (UC-09)
SELECT eventtime, useridentity.arn AS who, sourceipaddress,
       json_extract_scalar(additionaleventdata, '$.MFAUsed') AS mfa_used,
       json_extract_scalar(responseelements, '$.ConsoleLogin') AS result
FROM niletech_logs.cloudtrail_logs
WHERE day >= date_format(current_date - interval '7' day, '%Y/%m/%d')
  AND eventname = 'ConsoleLogin'
ORDER BY eventtime DESC;
