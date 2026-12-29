import json

from botocore.exceptions import ClientError

from aws_auditor import cli


def open_ssh(session):
    ec2 = session.client("ec2")
    group = ec2.describe_security_groups()["SecurityGroups"][0]
    ec2.authorize_security_group_ingress(
        GroupId=group["GroupId"], IpProtocol="tcp", FromPort=22, ToPort=22, CidrIp="0.0.0.0/0"
    )


def broken_check(session):
    raise ClientError({"Error": {"Code": "AccessDenied", "Message": "no"}}, "Describe")


def test_json_report(session, capsys):
    open_ssh(session)
    assert cli.main(["--region", "eu-west-2", "--format", "json"]) == cli.EXIT_OK
    report = json.loads(capsys.readouterr().out)
    assert report["findings"][0]["severity"] == "HIGH"
    assert report["errors"] == []


def test_fail_on_threshold(session):
    open_ssh(session)
    assert cli.main(["--region", "eu-west-2", "--fail-on", "high"]) == cli.EXIT_FINDINGS
    assert cli.main(["--region", "eu-west-2", "--fail-on", "critical"]) == cli.EXIT_OK


def test_failed_check_does_not_hide_other_findings(session):
    open_ssh(session)
    findings, errors = cli.run_checks(session, [broken_check, *cli.ALL_CHECKS])
    assert len(findings) == 1
    assert "AccessDenied" in errors[0]


def test_incomplete_scan_is_an_error(session, monkeypatch):
    monkeypatch.setattr(cli, "run_checks", lambda session: ([], ["broken_check: AccessDenied"]))
    assert cli.main(["--region", "eu-west-2"]) == cli.EXIT_ERROR
