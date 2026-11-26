# IAM setup for CLOUDSNARE

CLOUDSNARE splits its AWS permissions by role, so each part can do only what it
needs.

| Policy | Used by | Grants |
|---|---|---|
| `cloudsnare-scanner-policy.json` | MAP (scan), CAPTURE (CloudTrail), billing alarm | Read/describe only, plus creating the billing alarm |
| `cloudsnare-remediation-policy.json` | ACT (apply approved fixes) | Exactly the three fixes it can apply: S3 Block Public Access, revoke an open security-group rule, remove a public Lambda URL |

Every action in these files is one the code actually calls — nothing extra.

## Attach a policy (AWS Console)

1. IAM → Policies → **Create policy** → JSON tab.
2. Paste the contents of the policy file.
3. Name it (e.g. `CloudsnareScannerPolicy`) → Create.
4. IAM → Users → your CLOUDSNARE user → **Add permissions** → attach it.

## What these policies do not cover

- **Deploying decoys** (`deception/deploy.py`) runs Terraform, which creates and
  deletes S3 buckets, IAM users and access keys. That needs broad write access,
  so run it with an admin profile in an isolated account. No least-privilege
  policy is shipped for it.
- **The Cloud Assistant** (`agent/`) creates buckets and EC2 instances when a
  user confirms, so it also needs write access beyond the scanner policy.

## Why least-privilege matters here

This is a security project: the tooling should follow the same principle it
checks for. The scanner can look, but it can't touch; the remediation policy can
apply its three fixes and nothing else.
