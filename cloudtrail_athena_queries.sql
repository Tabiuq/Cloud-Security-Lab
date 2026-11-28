-- ===========================================================================
-- Cloud Security Lab - CloudTrail threat-hunting queries for Amazon Athena
--
-- 1. Create the table (replace <LOG_BUCKET> and <ACCOUNT_ID>; the hardened
--    Terraform writes trails to s3://<LOG_BUCKET>/cloudtrail/AWSLogs/<ACCOUNT_ID>/).
-- 2. Run the hunts below. Each maps to a lab and a MITRE ATT&CK technique.
-- ===========================================================================

CREATE EXTERNAL TABLE IF NOT EXISTS cloudtrail_logs (
  eventversion STRING,
  useridentity STRUCT<
    type: STRING, principalid: STRING, arn: STRING, accountid: STRING,
    invokedby: STRING, accesskeyid: STRING, username: STRING,
    sessioncontext: STRUCT<
      attributes: STRUCT<mfaauthenticated: STRING, creationdate: STRING>,
      sessionissuer: STRUCT<type: STRING, principalid: STRING, arn: STRING, accountid: STRING, username: STRING>>>,
  eventtime STRING,
  eventsource STRING,
  eventname STRING,
  awsregion STRING,
  sourceipaddress STRING,
  useragent STRING,
  errorcode STRING,
  errormessage STRING,
  requestparameters STRING,
  responseelements STRING,
  additionaleventdata STRING,
  requestid STRING,
  eventid STRING,
  readonly STRING,
  eventtype STRING,
  recipientaccountid STRING
)
ROW FORMAT SERDE 'org.apache.hive.hcatalog.data.JsonSerDe'
STORED AS INPUTFORMAT 'com.amazon.emr.cloudtrail.CloudTrailInputFormat'
OUTPUTFORMAT 'org.apache.hadoop.hive.ql.io.HiveIgnoreKeyTextOutputFormat'
LOCATION 's3://<LOG_BUCKET>/cloudtrail/AWSLogs/<ACCOUNT_ID>/CloudTrail/';


-- H1 (Lab 02) IAM privilege escalation via policy versions  [T1098 Account Manipulation]
SELECT eventtime, useridentity.arn AS actor, sourceipaddress, eventname,
       json_extract_scalar(requestparameters, '$.policyArn') AS policy_arn,
       json_extract_scalar(requestparameters, '$.setAsDefault') AS set_as_default
FROM cloudtrail_logs
WHERE eventsource = 'iam.amazonaws.com'
  AND eventname IN ('CreatePolicyVersion', 'SetDefaultPolicyVersion')
ORDER BY eventtime DESC;


-- H2 (Lab 02) Any IAM permission-changing call, grouped by actor  [T1098]
SELECT useridentity.arn AS actor, eventname, count(*) AS calls,
       min(eventtime) AS first_seen, max(eventtime) AS last_seen
FROM cloudtrail_logs
WHERE eventsource = 'iam.amazonaws.com'
  AND eventname IN ('AttachUserPolicy','AttachRolePolicy','PutUserPolicy','PutRolePolicy',
                    'CreatePolicyVersion','SetDefaultPolicyVersion','CreateAccessKey',
                    'CreateLoginProfile','UpdateAssumeRolePolicy','AddUserToGroup')
GROUP BY 1, 2
ORDER BY calls DESC;


-- H3 (Lab 02) Recon burst: many AccessDenied errors from one key  [T1580 Cloud Infrastructure Discovery]
SELECT useridentity.accesskeyid, useridentity.arn, sourceipaddress,
       count(*) AS denied, count(DISTINCT eventname) AS distinct_apis
FROM cloudtrail_logs
WHERE errorcode IN ('AccessDenied', 'Client.UnauthorizedOperation', 'AccessDeniedException')
GROUP BY 1, 2, 3
HAVING count(*) > 10
ORDER BY denied DESC;


-- H4 (Lab 01) Bucket exposure changes  [T1530 Data from Cloud Storage]
SELECT eventtime, useridentity.arn AS actor, eventname,
       json_extract_scalar(requestparameters, '$.bucketName') AS bucket, sourceipaddress
FROM cloudtrail_logs
WHERE eventsource = 's3.amazonaws.com'
  AND eventname IN ('PutBucketPolicy','DeleteBucketPolicy','PutBucketAcl',
                    'PutPublicAccessBlock','DeletePublicAccessBlock')
ORDER BY eventtime DESC;


-- H5 (Lab 03) Security group opened to the internet  [T1562.007 Disable or Modify Cloud Firewall]
SELECT eventtime, useridentity.arn AS actor, eventname,
       json_extract_scalar(requestparameters, '$.groupId') AS group_id, requestparameters
FROM cloudtrail_logs
WHERE eventsource = 'ec2.amazonaws.com'
  AND eventname IN ('AuthorizeSecurityGroupIngress', 'ModifySecurityGroupRules')
  AND (requestparameters LIKE '%0.0.0.0/0%' OR requestparameters LIKE '%::/0%')
ORDER BY eventtime DESC;


-- H6 (Lab 04) Defense evasion: someone tampering with logging/detection  [T1562.008 Disable Cloud Logs]
SELECT eventtime, useridentity.arn AS actor, eventsource, eventname, sourceipaddress
FROM cloudtrail_logs
WHERE eventname IN ('StopLogging','DeleteTrail','UpdateTrail','PutEventSelectors',
                    'DeleteDetector','UpdateDetector','DisassociateFromMasterAccount',
                    'DeleteFlowLogs','DeleteConfigurationRecorder','StopConfigurationRecorder')
ORDER BY eventtime DESC;


-- H7 Console logins without MFA, and root usage  [T1078.004 Valid Accounts: Cloud Accounts]
SELECT eventtime, useridentity.type, useridentity.arn, sourceipaddress,
       eventname,
       json_extract_scalar(additionaleventdata, '$.MFAUsed') AS mfa_used
FROM cloudtrail_logs
WHERE (eventname = 'ConsoleLogin' AND json_extract_scalar(additionaleventdata, '$.MFAUsed') = 'No')
   OR useridentity.type = 'Root'
ORDER BY eventtime DESC;
