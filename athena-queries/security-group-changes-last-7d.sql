-- Who changed security groups or network ACLs in the last 7 days (UC-09)
SELECT eventtime, eventname, useridentity.arn AS who, sourceipaddress, requestparameters
FROM niletech_logs.cloudtrail_logs
WHERE day >= date_format(current_date - interval '7' day, '%Y/%m/%d')
  AND eventname IN ('AuthorizeSecurityGroupIngress', 'AuthorizeSecurityGroupEgress', 'RevokeSecurityGroupIngress',
                    'RevokeSecurityGroupEgress', 'CreateSecurityGroup', 'DeleteSecurityGroup', 'ModifyInstanceAttribute',
                    'ModifyNetworkInterfaceAttribute', 'CreateNetworkAclEntry', 'ReplaceNetworkAclEntry', 'DeleteNetworkAclEntry')
ORDER BY eventtime DESC
LIMIT 200;
