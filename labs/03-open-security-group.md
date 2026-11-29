# Lab 03 — Admin ports exposed to the internet

**Objective:** Identify security groups exposing SSH/RDP to `0.0.0.0/0`, understand the risk, restrict them, and alert on future changes.

**MITRE ATT&CK:** T1133 External Remote Services · T1110 Brute Force · T1562.007 Disable or Modify Cloud Firewall · **CIS AWS:** 5.2, 5.4

## Background

Internet-wide scanners find a new SSH or RDP listener within minutes of it appearing. A security group with `0.0.0.0/0` on 22 or 3389 turns every weak password or unpatched service into an initial-access opportunity.

## 1. Discover

```bash
SG=$(cd terraform/vulnerable && terraform output -raw open_security_group_id)
aws ec2 describe-security-groups --group-ids "$SG" \
  --query 'SecurityGroups[].IpPermissions[].{Port:FromPort,CIDR:IpRanges[].CidrIp}'

# Every SG in the region that's open to the world:
aws ec2 describe-security-groups \
  --filters Name=ip-permission.cidr,Values=0.0.0.0/0 \
  --query 'SecurityGroups[].{ID:GroupId,Name:GroupName}' --output table

python3 scripts/audit.py   # HIGH findings for SSH and RDP
```

**Questions**
1. The lab launches no instance. Why is an open security group still a finding? (Think: who can attach it later?)
2. Why is the `default` security group a CIS finding even when nothing uses it?

## 2. Remediate

```bash
MYIP=$(curl -s https://checkip.amazonaws.com)/32
aws ec2 revoke-security-group-ingress --group-id "$SG" --protocol tcp --port 3389 --cidr 0.0.0.0/0
aws ec2 revoke-security-group-ingress --group-id "$SG" --protocol tcp --port 22   --cidr 0.0.0.0/0
aws ec2 authorize-security-group-ingress --group-id "$SG" --protocol tcp --port 22 --cidr "$MYIP"
```

Better: no inbound admin ports at all. Use **AWS Systems Manager Session Manager**, which gives shell access over an outbound HTTPS connection with IAM authentication and full session logging.

Compare with `aws_security_group.admin_restricted` and `aws_default_security_group.default` in the hardened stack. Note the variable validation in `hardened/variables.tf` that refuses `0.0.0.0/0`: a guardrail in code.

## 3. Detect

- Athena hunt **H5** finds `AuthorizeSecurityGroupIngress` calls containing `0.0.0.0/0`.
- Challenge: write an EventBridge rule (like the ones in `hardened/main.tf`) for `AuthorizeSecurityGroupIngress`, and test it by re-opening port 22 to the world for one minute.
- AWS Config managed rule `restricted-ssh` checks this continuously (Config has a cost; enable briefly).
