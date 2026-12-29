"""Shared test setup. moto fakes AWS, so tests never touch a real account."""

import boto3
import pytest
from moto import mock_aws


@pytest.fixture
def session(monkeypatch):
    # Fake keys: even if a mock were missed, a real account could not be reached.
    monkeypatch.delenv("AWS_PROFILE", raising=False)
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "testing")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "testing")
    monkeypatch.setenv("AWS_SESSION_TOKEN", "testing")
    with mock_aws():
        yield boto3.Session(region_name="eu-west-2")
