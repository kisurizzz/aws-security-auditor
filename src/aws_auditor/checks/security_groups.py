"""Find security groups that let the whole internet in."""

import boto3

from aws_auditor.models import Finding, Severity

CHECK_ID = "EC2-001"
ISO_CONTROLS = ("A.8.20 Networks security", "A.8.22 Segregation of networks")

ANYWHERE = {"0.0.0.0/0", "::/0"}

# Web traffic is normally meant to be public, so these ports are not reported.
PUBLIC_WEB_PORTS = {80, 443}

# Admin and database ports that should never face the internet.
SENSITIVE_PORTS = {
    22: "SSH",
    1433: "SQL Server",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    6379: "Redis",
    27017: "MongoDB",
}


def check_open_security_groups(session: boto3.Session) -> list[Finding]:
    """Report inbound rules open to any address in the session's region."""
    ec2 = session.client("ec2")
    findings = []

    # AWS returns long lists in pages. A paginator fetches every page for us.
    for page in ec2.get_paginator("describe_security_groups").paginate():
        for group in page["SecurityGroups"]:
            for rule in group["IpPermissions"]:
                result = _assess_rule(rule)
                if result is None:
                    continue
                severity, exposure = result
                findings.append(
                    Finding(
                        check_id=CHECK_ID,
                        severity=severity,
                        resource=f"{group['GroupId']} ({group['GroupName']})",
                        region=session.region_name,
                        problem=f"Open to the internet: {exposure}",
                        fix="Limit the rule to known IP ranges, or use SSM Session Manager "
                        "for admin access.",
                        iso_controls=ISO_CONTROLS,
                    )
                )
    return findings


def _assess_rule(rule: dict) -> tuple[Severity, str] | None:
    """Return the severity and a description, or None if the rule is acceptable."""
    sources = {r["CidrIp"] for r in rule.get("IpRanges", [])}
    sources |= {r["CidrIpv6"] for r in rule.get("Ipv6Ranges", [])}
    if not sources & ANYWHERE:
        return None

    protocol = rule["IpProtocol"]
    if protocol == "-1":  # AWS uses -1 to mean "all protocols and ports"
        return Severity.CRITICAL, "all protocols and ports"
    if protocol not in {"tcp", "udp"}:
        return None  # ICMP and other protocols do not use ports

    first, last = rule["FromPort"], rule["ToPort"]
    if first == last and first in PUBLIC_WEB_PORTS:
        return None

    ports = str(first) if first == last else f"{first}-{last}"
    exposed = [name for port, name in SENSITIVE_PORTS.items() if first <= port <= last]
    if exposed:
        return Severity.HIGH, f"{protocol} {ports} (includes {', '.join(exposed)})"
    return Severity.MEDIUM, f"{protocol} {ports}"
