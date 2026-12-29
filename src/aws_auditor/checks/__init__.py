"""The list of checks the tool runs.

A check is a function that takes a boto3 Session and returns a list of Findings.
To add one, write it in its own file, import it here and add it to ALL_CHECKS.
"""

from aws_auditor.checks.security_groups import check_open_security_groups

ALL_CHECKS = [
    check_open_security_groups,
]
