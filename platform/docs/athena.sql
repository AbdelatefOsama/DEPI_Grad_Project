-- Athena tables for "Log investigation". Run once in the Athena query editor (workgroup primary).
-- Replace the bucket name if yours differs. Partition projection on `day` (yyyy/MM/dd) means no
-- partitions to maintain, and the platform's saved queries only scan the days they need.

CREATE DATABASE IF NOT EXISTS niletech_logs;

-- VPC Flow Logs, default version 2 format, delivered to S3 (plain text, hourly files)
CREATE EXTERNAL TABLE IF NOT EXISTS niletech_logs.vpc_flow_logs (
  version int,
  account_id string,
  interface_id string,
  srcaddr string,
  dstaddr string,
  srcport int,
  dstport int,
  protocol bigint,
  packets bigint,
  bytes bigint,
  `start` bigint,
  `end` bigint,
  action string,
  log_status string
)
PARTITIONED BY (day string)
ROW FORMAT DELIMITED FIELDS TERMINATED BY ' '
LOCATION 's3://niletech-central-logs-048364544950/AWSLogs/048364544950/vpcflowlogs/eu-north-1/'
TBLPROPERTIES (
  'skip.header.line.count' = '1',
  'projection.enabled' = 'true',
  'projection.day.type' = 'date',
  'projection.day.format' = 'yyyy/MM/dd',
  'projection.day.range' = '2026/01/01,NOW',
  'projection.day.interval' = '1',
  'projection.day.interval.unit' = 'DAYS',
  'storage.location.template' = 's3://niletech-central-logs-048364544950/AWSLogs/048364544950/vpcflowlogs/eu-north-1/${day}'
);

-- CloudTrail management events for eu-north-1
CREATE EXTERNAL TABLE IF NOT EXISTS niletech_logs.cloudtrail_logs (
  eventversion string,
  useridentity struct<type:string, principalid:string, arn:string, accountid:string, invokedby:string,
                      accesskeyid:string, username:string,
                      sessioncontext:struct<attributes:struct<mfaauthenticated:string, creationdate:string>,
                                            sessionissuer:struct<type:string, principalid:string, arn:string, accountid:string, username:string>>>,
  eventtime string,
  eventsource string,
  eventname string,
  awsregion string,
  sourceipaddress string,
  useragent string,
  errorcode string,
  errormessage string,
  requestparameters string,
  responseelements string,
  additionaleventdata string,
  requestid string,
  eventid string,
  readonly string,
  resources array<struct<arn:string, accountid:string, type:string>>,
  eventtype string,
  apiversion string,
  recipientaccountid string,
  serviceeventdetails string,
  sharedeventid string,
  vpcendpointid string
)
PARTITIONED BY (day string)
ROW FORMAT SERDE 'org.apache.hive.hcatalog.data.JsonSerDe'
STORED AS INPUTFORMAT 'com.amazon.emr.cloudtrail.CloudTrailInputFormat'
OUTPUTFORMAT 'org.apache.hadoop.hive.ql.io.HiveIgnoreKeyTextOutputFormat'
LOCATION 's3://niletech-central-logs-048364544950/AWSLogs/048364544950/CloudTrail/eu-north-1/'
TBLPROPERTIES (
  'projection.enabled' = 'true',
  'projection.day.type' = 'date',
  'projection.day.format' = 'yyyy/MM/dd',
  'projection.day.range' = '2026/01/01,NOW',
  'projection.day.interval' = '1',
  'projection.day.interval.unit' = 'DAYS',
  'storage.location.template' = 's3://niletech-central-logs-048364544950/AWSLogs/048364544950/CloudTrail/eu-north-1/${day}'
);
