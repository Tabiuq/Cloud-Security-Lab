# Cloud Security Lab (AWS)

A hands-on AWS security lab built with Terraform. It deploys an **intentionally misconfigured** environment, walks through finding and exploiting each weakness, then rebuilds it **hardened** with logging, threat detection and alerting. Every lab follows the same loop:

**Discover → Exploit → Remediate → Detect**

| Lab | Misconfiguration | Skills | ATT&CK |
|---|---|---|---|
| [01](labs/01-public-s3-bucket.md) | Public S3 bucket with "sensitive" data | S3 policies, Block Public Access, anonymous access testing | T1530 |
| [02](labs/02-iam-privilege-escalation.md) | IAM user can rewrite its own policy | IAM policy analysis, privilege escalation, CloudTrail forensics | T1078.004, T1098 |
| [03](labs/03-open-security-group.md) | SSH/RDP open to 0.0.0.0/0 | Network controls, SSM Session Manager, guardrails in code | T1133, T1562.007 |
| [04](labs/04-logging-and-threat-detection.md) | No CloudTrail trail, no GuardDuty | CloudTrail, GuardDuty, EventBridge alerting, Athena threat hunting | T1562.008 |

## Interactive simulation

Open [`Cloud Incident Simulation.html`](Cloud%20Incident%20Simulation.html) locally in any modern browser, or play it online: **[Cloud Incident Simulation](https://tabiuq.github.io/Cloud-Security-Lab/Cloud%20Incident%20Simulation.html)** (GitHub Pages).

## Repository layout

```
terraform/
  vulnerable/     intentionally insecure environment (Labs 01-04)
  hardened/       same resources, CIS-aligned + CloudTrail, GuardDuty, Access Analyzer, alerts
scripts/
  audit.py        read-only boto3 auditor: S3, IAM, security groups, CloudTrail, GuardDuty
detections/
  cloudtrail_athena_queries.sql   7 threat hunts mapped to the labs and ATT&CK
labs/             step-by-step guides with questions and deliverables
```

## Prerequisites

- A **dedicated sandbox AWS account** (use AWS Organizations or a fresh account; never production)
- Terraform ≥ 1.5, AWS CLI v2, Python 3.9+ with `pip install boto3`
- An admin profile for deployment: `aws configure --profile lab-admin && export AWS_PROFILE=lab-admin`
- A **billing alarm** or AWS Budget set at a few dollars

> **Troubleshooting:** if `terraform apply` on the vulnerable stack fails on the bucket policy with `AccessDenied`, account-level S3 Block Public Access is on (a good thing!). Turn it off temporarily in S3 → *Block Public Access settings for this account*, and turn it back on in Lab 01 step 3.

## Quick start

```bash
# 1. Baseline audit of your empty sandbox
python3 scripts/audit.py

# 2. Deploy the vulnerable environment
cd terraform/vulnerable
terraform init && terraform apply

# 3. Audit again and see the findings appear
python3 ../../scripts/audit.py --json findings-before.json

# 4. Work through labs/01 to labs/04

# 5. Deploy the hardened environment and compare
cd ../hardened
terraform init
terraform apply -var="admin_cidr=$(curl -s https://checkip.amazonaws.com)/32" -var="alert_email=you@example.com"
```

## Sample audit output

```
SEV      SERVICE     RESOURCE                              ISSUE
--------------------------------------------------------------------------------------------------------------
CRITICAL S3          csl-public-data-1a2b3c4d              Bucket policy makes the bucket PUBLIC
                                                           -> Remove the Principal '*' statement and enable Block Public Access  [CIS 2.1.4]
HIGH     IAM         user/csl-developer                    Policy csl-developer-policy allows privilege escalation via iam:createpolicyversion, iam:setdefaultpolicyversion
HIGH     EC2         sg-0abc123 (csl-wide-open)            SSH (22) open to the internet
HIGH     EC2         sg-0abc123 (csl-wide-open)            RDP (3389) open to the internet
HIGH     CloudTrail  us-east-1                             No active multi-region CloudTrail trail
HIGH     GuardDuty   us-east-1                             GuardDuty is not enabled
```
*(Illustrative output; IDs and the exact list will differ in your account.)*

The script exits non-zero on HIGH/CRITICAL findings, so it can gate a CI pipeline.

## Vulnerable vs hardened

| Control | Vulnerable | Hardened |
|---|---|---|
| S3 public access | Block Public Access off, `Principal: *` policy | BPA on, ACLs disabled, TLS-only policy |
| S3 data protection | No versioning, no logging | SSE, versioning, server access logs |
| Identity | IAM user, long-lived keys, self-modifiable policy | Role assumed with MFA, least privilege, explicit Deny on escalation |
| Password policy | AWS default | 14+ chars, complexity, reuse prevention |
| Network | 22/3389 from 0.0.0.0/0 | 22 from one trusted /32, default SG emptied, EBS encrypted by default |
| Audit logging | None | Multi-region CloudTrail with log file validation |
| Threat detection | None | GuardDuty + IAM Access Analyzer |
| Alerting | None | EventBridge → SNS for GuardDuty high-severity, IAM escalation, S3 exposure |

## Cost and cleanup

Most resources here are free or nearly so (S3 storage is a few KB; no EC2 instances are launched). **GuardDuty** and **CloudTrail data stored in S3** can incur small charges after free trials. When you're done:

```bash
cd terraform/hardened   && terraform destroy
cd ../vulnerable        && terraform destroy
aws configure --profile csl-dev   # delete or blank out the lab credentials
```

Notes:
- `aws_iam_account_password_policy` and `aws_ebs_encryption_by_default` are account-wide settings. Destroying the hardened stack resets them.
- `aws_default_security_group` removes all rules from the default VPC's default security group.

## Safety

The vulnerable stack exposes a bucket to the internet and creates an over-privileged user with access keys. All data in it is fake. Deploy it only in an account you own, keep it up only while you work, and never reuse these patterns in real infrastructure. Run the privilege-escalation techniques only against accounts you are authorized to test.

## References

- CIS Amazon Web Services Foundations Benchmark
- AWS Security Reference Architecture
- MITRE ATT&CK Cloud Matrix (IaaS)
- Rhino Security Labs: AWS IAM privilege escalation methods
