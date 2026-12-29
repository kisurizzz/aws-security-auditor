"""Command-line entry point: run every check and print a report."""

import argparse
import json
import sys

import boto3
from botocore.exceptions import BotoCoreError, ClientError

from aws_auditor.checks import ALL_CHECKS
from aws_auditor.models import Finding, Severity

EXIT_OK = 0
EXIT_FINDINGS = 1
EXIT_ERROR = 2


def run_checks(session: boto3.Session, checks=ALL_CHECKS) -> tuple[list[Finding], list[str]]:
    """Run each check. One failing check must not stop or hide the others."""
    findings: list[Finding] = []
    errors: list[str] = []
    for check in checks:
        try:
            findings.extend(check(session))
        except (BotoCoreError, ClientError) as error:
            errors.append(f"{check.__name__}: {error}")
    findings.sort(key=lambda finding: finding.severity, reverse=True)
    return findings, errors


def print_text(account: str, region: str, findings: list[Finding], errors: list[str]) -> None:
    print(f"Account {account} | Region {region}\n")
    for finding in findings:
        print(f"[{finding.severity.name}] {finding.check_id} {finding.resource}")
        print(f"  Problem: {finding.problem}")
        print(f"  Fix:     {finding.fix}")
        print(f"  ISO:     {'; '.join(finding.iso_controls)}\n")
    print(f"{len(findings)} finding(s), {len(errors)} check(s) could not run")


def parse_args(argv: list[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(prog="aws-auditor", description=__doc__)
    parser.add_argument("--profile", help="AWS profile to use")
    parser.add_argument("--region", help="AWS region to scan, for example eu-west-2")
    parser.add_argument("--format", choices=["text", "json"], default="text")
    parser.add_argument(
        "--fail-on",
        choices=[severity.name.lower() for severity in Severity],
        help="exit with code 1 if a finding is at least this serious (useful in CI)",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    try:
        session = boto3.Session(profile_name=args.profile, region_name=args.region)
        if session.region_name is None:
            print("No region set. Use --region, for example eu-west-2.", file=sys.stderr)
            return EXIT_ERROR
        account = session.client("sts").get_caller_identity()["Account"]
    except (BotoCoreError, ClientError) as error:
        print(f"Could not connect to AWS: {error}", file=sys.stderr)
        return EXIT_ERROR

    findings, errors = run_checks(session)

    if args.format == "json":
        report = {
            "account": account,
            "region": session.region_name,
            "findings": [finding.to_dict() for finding in findings],
            "errors": errors,
        }
        print(json.dumps(report, indent=2))
    else:
        print_text(account, session.region_name, findings, errors)

    for error in errors:
        print(f"Check failed: {error}", file=sys.stderr)
    if errors:  # an incomplete scan must never look like a clean one
        return EXIT_ERROR
    if args.fail_on and any(f.severity >= Severity[args.fail_on.upper()] for f in findings):
        return EXIT_FINDINGS
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
