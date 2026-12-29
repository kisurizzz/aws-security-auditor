# AWS Security Auditor

A read-only Python command-line tool that checks an AWS account for risky settings, rates each finding and maps it to ISO/IEC 27001:2022 Annex A controls.

**Status:** early version. One check works and four are planned.

## Checks

| ID | Check | ISO/IEC 27001:2022 | Status |
|---|---|---|---|
| EC2-001 | Security groups open to the internet | A.8.20, A.8.22 | Done |
| IAM-001 | Access keys older than 90 days | A.5.17 | Planned |
| IAM-002 | Console users without MFA | A.8.5 | Planned |
| S3-001 | Buckets without full public access blocking | A.8.3 | Planned |
| LOG-001 | No active multi-region CloudTrail | A.8.15 | Planned |

The mappings show which control a finding relates to. Passing a check does not prove compliance.

## Install

Needs Python 3.11 or later.

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
```

## Use

```bash
aws-auditor --profile my-profile --region eu-west-2
aws-auditor --profile my-profile --region eu-west-2 --format json
aws-auditor --profile my-profile --region eu-west-2 --fail-on high
```

Example output (made-up account):

```text
Account 123456789012 | Region eu-west-2

[HIGH] EC2-001 sg-0123456789abcdef0 (demo)
  Problem: Open to the internet: tcp 22 (includes SSH)
  Fix:     Limit the rule to known IP ranges, or use SSM Session Manager for admin access.
  ISO:     A.8.20 Networks security; A.8.22 Segregation of networks

1 finding(s), 0 check(s) could not run
```

| Exit code | Meaning |
|---|---|
| 0 | Scan finished |
| 1 | A finding met the `--fail-on` level |
| 2 | Could not connect, or at least one check could not run |

## Permissions

The tool only reads settings. [docs/iam-policy.json](docs/iam-policy.json) lists the exact permissions it needs. Run it with an IAM role that has only this policy, not with an admin login. Only scan accounts you own or have permission to test.

## Test

```bash
pytest
ruff check .
```

Tests use [moto](https://github.com/getmoto/moto) to fake AWS, so they need no account and cost nothing.

## Limits

- Scans one region per run.
- The security group check reads IPv4 and IPv6 ranges for TCP, UDP and "all traffic" rules. It does not check prefix lists or whether a group is attached to anything.
