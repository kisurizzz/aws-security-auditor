# Next checks

Build these in order. They go from easier to harder.

For each one:

1. Create the file in `src/aws_auditor/checks/`.
2. Write a failing test first, using `tests/test_security_groups.py` as a guide.
3. Write the check until the test passes.
4. Add the function to `ALL_CHECKS` in `src/aws_auditor/checks/__init__.py`.
5. Add the new permissions to `docs/iam-policy.json` and update the README table.
6. Update the role in AWS, then run the auditor:

```bash
aws iam put-role-policy --role-name aws-auditor-readonly \
  --policy-name auditor-read-only \
  --policy-document file://docs/iam-policy.json --profile personal
aws-auditor --profile auditor --region eu-west-2
```

If you forget step 6, the check fails with `AccessDenied` and the tool exits with code 2. That is the role doing its job.

IAM is global, so use `region="global"` in IAM findings.

## 1. IAM-001: old access keys

- **Goal:** report active keys older than 90 days.
- **boto3 calls:** `list_users`, `list_access_keys` (both have paginators).
- **You learn:** nested loops and dates.
- **Watch out:** `CreateDate` has a timezone, so compare it with `datetime.now(timezone.utc)`.
- **Test:** pass the current time or the age limit into the function so you can test old keys easily.

## 2. IAM-002: console users without MFA

- **Goal:** report users who have a console password but no MFA device.
- **boto3 calls:** `list_users`, `get_login_profile`, `list_mfa_devices`.
- **You learn:** handling an expected error.
- **Watch out:** `get_login_profile` raises `NoSuchEntity` when a user has no password. That is normal. Other errors must still be raised.
- **Think about:** why is the root user not in this list, and how could you check it?

## 3. S3-001: public access blocking

- **Goal:** report buckets where any of the four Block Public Access settings is off.
- **boto3 calls:** `list_buckets`, `get_public_access_block`.
- **You learn:** working with dictionaries and `all()`.
- **Watch out:** a bucket with no settings raises `NoSuchPublicAccessBlockConfiguration`. That is a finding, not a crash.
- **Think about:** the same settings can be set for the whole account. How should that change the severity?

## 4. LOG-001: CloudTrail

- **Goal:** report an account with no multi-region trail that is logging.
- **boto3 calls:** `describe_trails`, `get_trail_status`.
- **You learn:** reporting something that is missing.
- **Watch out:** a trail can exist but be switched off. Check `IsLogging`.

## Questions to be ready for in an interview

- Why does the tool use a paginator?
- Why does a failed check give exit code 2 and not "no findings"?
- Why is a port range such as 3000-4000 rated high?
- Why does the tool have its own IAM policy when AWS has a ready-made `SecurityAudit` policy?
