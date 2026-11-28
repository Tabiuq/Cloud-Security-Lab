#!/usr/bin/env python3
"""
Cloud Security Lab - AWS misconfiguration auditor.

Read-only checks against the account your AWS credentials point at:
  S3   - Block Public Access, public bucket policies, default encryption
  IAM  - root access keys, users without MFA, stale/long-lived access keys,
         wildcard admin policies, self-escalation permissions
  EC2  - security groups exposing admin ports to 0.0.0.0/0 or ::/0
  Logging/Detection - CloudTrail multi-region + validation, GuardDuty enabled

Usage:
  pip install boto3
  python3 scripts/audit.py                 # table output
  python3 scripts/audit.py --json out.json # also write JSON findings
  python3 scripts/audit.py --region us-east-1

Exit code is 1 if any HIGH or CRITICAL finding exists (useful in CI).
"""
import argparse
import datetime as dt
import json
import sys

try:
    import boto3
    from botocore.exceptions import ClientError
except ImportError:  # pragma: no cover
    sys.exit("boto3 is required: pip install boto3")

ADMIN_PORTS = {22: "SSH", 3389: "RDP", 3306: "MySQL", 5432: "PostgreSQL", 1433: "MSSQL", 6379: "Redis", 27017: "MongoDB"}
ESCALATION_ACTIONS = {
    "iam:createpolicyversion", "iam:setdefaultpolicyversion", "iam:attachuserpolicy",
    "iam:attachrolepolicy", "iam:putuserpolicy", "iam:putrolepolicy", "iam:passrole",
    "iam:createaccesskey", "iam:createloginprofile", "iam:updateloginprofile",
    "iam:updateassumerolepolicy", "iam:addusertogroup", "iam:*", "*",
}
SEV_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
KEY_MAX_AGE_DAYS = 90

findings = []


def add(severity, service, resource, issue, fix, cis=""):
    findings.append({"severity": severity, "service": service, "resource": resource,
                     "issue": issue, "remediation": fix, "cis": cis})


def as_list(x):
    return x if isinstance(x, list) else [x]


# ----------------------------------------------------------------- S3
def check_s3(session):
    s3 = session.client("s3")
    account_id = session.client("sts").get_caller_identity()["Account"]
    try:
        acct_bpa = session.client("s3control").get_public_access_block(AccountId=account_id)["PublicAccessBlockConfiguration"]
        if not all(acct_bpa.values()):
            add("MEDIUM", "S3", f"account {account_id}", "Account-level Block Public Access is not fully enabled",
                "Enable all four account-level Block Public Access settings", "CIS 2.1.4")
    except ClientError:
        add("MEDIUM", "S3", f"account {account_id}", "Account-level Block Public Access is not configured",
            "Enable all four account-level Block Public Access settings", "CIS 2.1.4")

    for b in s3.list_buckets().get("Buckets", []):
        name = b["Name"]
        try:
            bpa = s3.get_public_access_block(Bucket=name)["PublicAccessBlockConfiguration"]
            bpa_ok = all(bpa.values())
        except ClientError:
            bpa_ok = False
        try:
            public = s3.get_bucket_policy_status(Bucket=name)["PolicyStatus"]["IsPublic"]
        except ClientError:
            public = False
        if public:
            add("CRITICAL", "S3", name, "Bucket policy makes the bucket PUBLIC",
                "Remove the Principal '*' statement and enable Block Public Access", "CIS 2.1.4")
        elif not bpa_ok:
            add("MEDIUM", "S3", name, "Bucket-level Block Public Access not fully enabled",
                "Enable all four Block Public Access settings on the bucket", "CIS 2.1.4")
        try:
            s3.get_bucket_encryption(Bucket=name)
        except ClientError as e:
            if e.response["Error"]["Code"] == "ServerSideEncryptionConfigurationNotFoundError":
                add("LOW", "S3", name, "No explicit default encryption configuration",
                    "Set SSE-S3 or SSE-KMS default encryption", "CIS 2.1.1")
        if s3.get_bucket_versioning(Bucket=name).get("Status") != "Enabled":
            add("LOW", "S3", name, "Versioning disabled (no recovery from deletion/ransomware)",
                "Enable versioning, consider MFA Delete or Object Lock")


# ----------------------------------------------------------------- IAM
def policy_statements(doc):
    if isinstance(doc, str):
        doc = json.loads(doc)
    return as_list(doc.get("Statement", []))


def analyse_policy(doc, principal, policy_name):
    for st in policy_statements(doc):
        if st.get("Effect") != "Allow":
            continue
        actions = {a.lower() for a in as_list(st.get("Action", []))}
        resources = as_list(st.get("Resource", []))
        if "*" in actions and "*" in resources:
            add("CRITICAL", "IAM", principal, f"Policy {policy_name} grants full admin (*:* on *)",
                "Replace with least-privilege actions and resources", "CIS 1.16")
            continue
        risky = sorted(actions & ESCALATION_ACTIONS)
        if risky:
            add("HIGH", "IAM", principal, f"Policy {policy_name} allows privilege escalation via {', '.join(risky)}",
                "Remove these actions or add an explicit Deny / permissions boundary")


def check_iam(session):
    iam = session.client("iam")
    summary = iam.get_account_summary()["SummaryMap"]
    if summary.get("AccountAccessKeysPresent"):
        add("CRITICAL", "IAM", "root", "Root user has access keys", "Delete root access keys", "CIS 1.4")
    if not summary.get("AccountMFAEnabled"):
        add("CRITICAL", "IAM", "root", "Root user has no MFA", "Enable hardware or virtual MFA on root", "CIS 1.5")

    now = dt.datetime.now(dt.timezone.utc)
    for page in iam.get_paginator("list_users").paginate():
        for u in page["Users"]:
            name = u["UserName"]
            has_console = True
            try:
                iam.get_login_profile(UserName=name)
            except ClientError:
                has_console = False
            if has_console and not iam.list_mfa_devices(UserName=name)["MFADevices"]:
                add("HIGH", "IAM", name, "Console user without MFA", "Require MFA for all console users", "CIS 1.10")
            for k in iam.list_access_keys(UserName=name)["AccessKeyMetadata"]:
                age = (now - k["CreateDate"]).days
                if k["Status"] == "Active" and age > KEY_MAX_AGE_DAYS:
                    add("MEDIUM", "IAM", name, f"Access key {k['AccessKeyId']} is {age} days old",
                        "Rotate keys every 90 days or move to roles/SSO", "CIS 1.14")
                elif k["Status"] == "Active":
                    add("LOW", "IAM", name, f"Long-lived access key {k['AccessKeyId']} in use",
                        "Prefer IAM roles, IAM Identity Center or short-lived credentials")
            for p in iam.list_attached_user_policies(UserName=name)["AttachedPolicies"]:
                pol = iam.get_policy(PolicyArn=p["PolicyArn"])["Policy"]
                ver = iam.get_policy_version(PolicyArn=p["PolicyArn"], VersionId=pol["DefaultVersionId"])
                analyse_policy(ver["PolicyVersion"]["Document"], f"user/{name}", p["PolicyName"])
            for pn in iam.list_user_policies(UserName=name)["PolicyNames"]:
                doc = iam.get_user_policy(UserName=name, PolicyName=pn)["PolicyDocument"]
                analyse_policy(doc, f"user/{name}", pn + " (inline)")


# ----------------------------------------------------------------- EC2
def check_security_groups(session):
    ec2 = session.client("ec2")
    for page in ec2.get_paginator("describe_security_groups").paginate():
        for sg in page["SecurityGroups"]:
            label = f"{sg['GroupId']} ({sg['GroupName']})"
            for perm in sg.get("IpPermissions", []):
                open_v4 = any(r.get("CidrIp") == "0.0.0.0/0" for r in perm.get("IpRanges", []))
                open_v6 = any(r.get("CidrIpv6") == "::/0" for r in perm.get("Ipv6Ranges", []))
                if not (open_v4 or open_v6):
                    continue
                if perm.get("IpProtocol") == "-1":
                    add("CRITICAL", "EC2", label, "All traffic allowed from the internet",
                        "Restrict to specific ports and trusted CIDRs", "CIS 5.2")
                    continue
                lo, hi = perm.get("FromPort", 0), perm.get("ToPort", 65535)
                for port, svc in ADMIN_PORTS.items():
                    if lo <= port <= hi:
                        add("HIGH", "EC2", label, f"{svc} ({port}) open to the internet",
                            "Restrict to a trusted /32 or use SSM Session Manager", "CIS 5.2" if port in (22, 3389) else "")
            if sg["GroupName"] == "default" and (sg.get("IpPermissions") or sg.get("IpPermissionsEgress")):
                add("LOW", "EC2", label, "Default security group has rules",
                    "Remove all rules from default security groups", "CIS 5.4")


# ----------------------------------------------------------------- Logging / detection
def check_logging(session, region):
    ct = session.client("cloudtrail", region_name=region)
    trails = ct.describe_trails(includeShadowTrails=True)["trailList"]
    good = False
    for t in trails:
        status = ct.get_trail_status(Name=t["TrailARN"])
        if t.get("IsMultiRegionTrail") and status.get("IsLogging"):
            good = True
            if not t.get("LogFileValidationEnabled"):
                add("MEDIUM", "CloudTrail", t["Name"], "Log file validation disabled",
                    "Enable log file integrity validation", "CIS 3.2")
    if not good:
        add("HIGH", "CloudTrail", region, "No active multi-region CloudTrail trail",
            "Create a multi-region trail with log file validation", "CIS 3.1")

    gd = session.client("guardduty", region_name=region)
    detectors = gd.list_detectors()["DetectorIds"]
    if not detectors or gd.get_detector(DetectorId=detectors[0])["Status"] != "ENABLED":
        add("HIGH", "GuardDuty", region, "GuardDuty is not enabled",
            "Enable GuardDuty in every active region")


# ----------------------------------------------------------------- output
def print_table():
    if not findings:
        print("\nNo findings. Nice.")
        return
    findings.sort(key=lambda f: (SEV_ORDER[f["severity"]], f["service"]))
    print(f"\n{'SEV':<9}{'SERVICE':<12}{'RESOURCE':<38}ISSUE")
    print("-" * 110)
    for f in findings:
        print(f"{f['severity']:<9}{f['service']:<12}{f['resource'][:36]:<38}{f['issue']}")
        print(f"{'':<59}-> {f['remediation']}{'  [' + f['cis'] + ']' if f['cis'] else ''}")
    counts = {s: sum(1 for f in findings if f["severity"] == s) for s in SEV_ORDER}
    print("-" * 110)
    print("  ".join(f"{s}: {n}" for s, n in counts.items()))


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--region", default=None, help="Region for regional checks (default: session region)")
    ap.add_argument("--profile", default=None, help="AWS CLI profile to use")
    ap.add_argument("--json", metavar="FILE", help="Write findings as JSON")
    args = ap.parse_args()

    session = boto3.Session(profile_name=args.profile, region_name=args.region)
    region = session.region_name or "us-east-1"
    ident = session.client("sts").get_caller_identity()
    print(f"Auditing account {ident['Account']} as {ident['Arn']} (region {region})")

    for name, fn in [("S3", lambda: check_s3(session)), ("IAM", lambda: check_iam(session)),
                     ("EC2", lambda: check_security_groups(session)), ("Logging", lambda: check_logging(session, region))]:
        try:
            fn()
        except ClientError as e:
            print(f"[!] {name} checks skipped: {e.response['Error']['Code']}", file=sys.stderr)

    print_table()
    if args.json:
        with open(args.json, "w") as fh:
            json.dump({"account": ident["Account"], "region": region,
                       "generated": dt.datetime.now(dt.timezone.utc).isoformat(), "findings": findings}, fh, indent=2)
        print(f"\nJSON written to {args.json}")
    sys.exit(1 if any(f["severity"] in ("CRITICAL", "HIGH") for f in findings) else 0)


if __name__ == "__main__":
    main()
