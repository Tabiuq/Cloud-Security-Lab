# Lab 01 — Public S3 bucket data exposure

**Objective:** Find a publicly exposed S3 bucket, prove the exposure the way an outsider would, then fix it and add detection.

**MITRE ATT&CK:** T1530 Data from Cloud Storage · **CIS AWS:** 2.1.1, 2.1.4

## Background

Misconfigured S3 buckets are behind some of the largest cloud data leaks. The usual cause is not a sophisticated exploit: someone turns off Block Public Access and attaches a bucket policy with `"Principal": "*"`.

## 1. Discover

```bash
cd terraform/vulnerable
BUCKET=$(terraform output -raw public_bucket)

# As the account owner: what does the bucket allow?
aws s3api get-public-access-block --bucket "$BUCKET"     # all false
aws s3api get-bucket-policy-status --bucket "$BUCKET"    # IsPublic: true
aws s3api get-bucket-policy --bucket "$BUCKET" --query Policy --output text | python3 -m json.tool
```

Run the auditor and note the CRITICAL finding:

```bash
python3 ../../scripts/audit.py
```

## 2. Exploit (as an anonymous outsider)

No credentials needed. This is exactly what an internet scanner does:

```bash
aws s3 ls "s3://$BUCKET" --recursive --no-sign-request
aws s3 cp "s3://$BUCKET/backups/app-config.env" - --no-sign-request
curl "$(terraform output -raw public_object_url)"
```

**Questions**
1. What sensitive data types are exposed? Which would trigger breach notification obligations if it were real?
2. Why is `s3:ListBucket` to `*` worse than `s3:GetObject` alone?
3. Where would you look to find out whether anyone *else* already downloaded the files? (Hint: S3 server access logs or CloudTrail data events, neither of which is enabled here. That's a finding too.)

## 3. Remediate

Quick fix in the console or CLI:

```bash
aws s3api delete-bucket-policy --bucket "$BUCKET"
aws s3api put-public-access-block --bucket "$BUCKET" \
  --public-access-block-configuration BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true
aws s3 ls "s3://$BUCKET" --no-sign-request   # should now fail: AccessDenied
```

Durable fix: compare `aws_s3_bucket.public_data` here with `aws_s3_bucket.data` in `terraform/hardened/main.tf`. The hardened version adds Block Public Access, default encryption, versioning, `BucketOwnerEnforced` (no ACLs), a TLS-only policy and access logging.

Also enable it **account-wide** so no future bucket can be made public:

```bash
aws s3control put-public-access-block --account-id "$(aws sts get-caller-identity --query Account --output text)" \
  --public-access-block-configuration BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true
```

## 4. Detect

- EventBridge rule `csl-s3-made-public` in the hardened stack alerts on `PutBucketPolicy`, `PutBucketAcl` and `DeletePublicAccessBlock`.
- Athena hunt **H4** in `detections/cloudtrail_athena_queries.sql`.
- IAM Access Analyzer (deployed in the hardened stack) reports buckets shared outside the account.

## Deliverable

Write up a short finding: title, severity, evidence (command output), business impact, remediation, and detection. This is the format you'd use in a real cloud security assessment.
