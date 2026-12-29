import pytest

from aws_auditor.checks.security_groups import check_open_security_groups
from aws_auditor.models import Severity


def add_group(session, protocol, first, last, cidr="0.0.0.0/0", ipv6=False):
    ec2 = session.client("ec2")
    vpc_id = ec2.describe_vpcs()["Vpcs"][0]["VpcId"]
    group_id = ec2.create_security_group(GroupName="demo", Description="demo", VpcId=vpc_id)[
        "GroupId"
    ]
    rule = {"IpProtocol": protocol}
    if protocol != "-1":
        rule |= {"FromPort": first, "ToPort": last}
    if ipv6:
        rule["Ipv6Ranges"] = [{"CidrIpv6": cidr}]
    else:
        rule["IpRanges"] = [{"CidrIp": cidr}]
    ec2.authorize_security_group_ingress(GroupId=group_id, IpPermissions=[rule])
    return group_id


@pytest.mark.parametrize(
    ("protocol", "first", "last", "expected"),
    [
        ("tcp", 22, 22, Severity.HIGH),
        ("tcp", 3000, 4000, Severity.HIGH),  # the range hides MySQL and RDP
        ("tcp", 8080, 8080, Severity.MEDIUM),
        ("-1", None, None, Severity.CRITICAL),
    ],
)
def test_reports_open_rules(session, protocol, first, last, expected):
    group_id = add_group(session, protocol, first, last)

    findings = check_open_security_groups(session)

    assert len(findings) == 1
    assert findings[0].severity == expected
    assert group_id in findings[0].resource


def test_reports_ipv6(session):
    add_group(session, "tcp", 22, 22, cidr="::/0", ipv6=True)
    assert len(check_open_security_groups(session)) == 1


def test_ignores_public_https(session):
    add_group(session, "tcp", 443, 443)
    assert check_open_security_groups(session) == []


def test_ignores_private_source(session):
    add_group(session, "tcp", 22, 22, cidr="10.0.0.0/8")
    assert check_open_security_groups(session) == []
