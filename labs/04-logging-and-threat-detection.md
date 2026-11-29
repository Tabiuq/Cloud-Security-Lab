# Lab 04 — Logging, threat detection and alerting

**Objective:** Close the visibility gap (no CloudTrail trail, no GuardDuty), generate test findings, route alerts to your inbox, and hunt with Athena.

**MITRE ATT&CK:** T1562.008 Disable or Modify Cloud Logs · **CIS AWS:** 3.1, 3.2, 4.x

## Background

Event history gives you 90 days of management events in the console, but nothing durable, nothing searchable at scale and no data events. Without a trail and threat detection you can't answer the most important question in an incident: *what did they do?*

## 1. Confirm the gap

```bash
aws cloudtrail describe-trails          # empty in a fresh lab account
aws guardduty list-detectors            # empty
python3 scripts/audit.py                # HIGH: no multi-region trail, GuardDuty off
```

## 2. Deploy the hardened stack

```bash
cd terraform/hardened
terraform init
terraform apply -var="admin_cidr=$(curl -s https://checkip.amazonaws.com)/32" \
                -var="alert_email=you@example.com"
```

Confirm the SNS subscription email AWS sends you. Re-run the auditor; the logging findings should be gone.

**Questions**
1. What does `enable_log_file_validation` protect against, and how would you verify it? (`aws cloudtrail validate-logs`)
2. Why does the log bucket's policy restrict `PutObject` to the CloudTrail service and a specific prefix?

## 3. Generate GuardDuty sample findings

```bash
DET=$(terraform output -raw guardduty_detector_id)
aws guardduty create-sample-findings --detector-id "$DET" \
  --finding-types "UnauthorizedAccess:IAMUser/InstanceCredentialExfiltration.OutsideAWS" \
                  "Recon:IAMUser/MaliciousIPCaller" \
                  "CryptoCurrency:EC2/BitcoinTool.B!DNS"
aws guardduty list-findings --detector-id "$DET"
```

High-severity samples reach your inbox through the `csl-guardduty-high` EventBridge rule. Triage one: what resource, which principal, what would you do first?

## 4. Replay Lab 02 with detection on

Re-run the escalation from Lab 02 (re-apply the vulnerable stack if you destroyed it). This time you should receive the `csl-iam-privilege-escalation` alert. Time how long it takes from API call to email.

## 5. Hunt with Athena

1. Open Athena, set a query result location (any private S3 prefix).
2. Run the `CREATE EXTERNAL TABLE` from `detections/cloudtrail_athena_queries.sql`, substituting the log bucket (`terraform output -raw log_bucket`) and account ID.
3. Wait ~15 minutes for logs to land, then run hunts H1–H7.

## 6. Attack the logging (defense evasion)

```bash
aws cloudtrail stop-logging --name csl-trail
aws cloudtrail start-logging --name csl-trail
```

Find your own `StopLogging` event with hunt **H6**. Challenge: write an EventBridge rule that alerts on it. In a real account this is one of the highest-priority alerts you can have.

## Deliverable

A one-page detection coverage table: technique → log source → detection (rule or hunt) → tested (yes/no). This is what interviewers mean by "detection engineering".
