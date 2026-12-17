"""Splunk HEC adapter security and transport tests."""

import json

import pytest

from sentinelai.integrations.models import IntegrationError
from sentinelai.integrations.splunk import SplunkHECAdapter


class FakeResponse:
    def __init__(self, body=b'{"text":"Success","code":0}'):
        self.body = body

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return False

    def read(self):
        return self.body


def test_splunk_hec_export_uses_auth_header_and_sanitized_event_payload():
    captured = {}

    def opener(request, timeout):
        captured["request"] = request
        captured["timeout"] = timeout
        return FakeResponse()

    adapter = SplunkHECAdapter(
        "https://splunk.example/services/collector/event",
        "private-token",
        index="sentinelai",
        source="sentinelai",
        sourcetype="security_event",
        request_opener=opener,
    )
    summary = adapter.export([{"record_type": "security_event", "description": "safe"}])
    payload = captured["request"].data.decode("utf-8")

    assert summary.exported == 1
    assert captured["timeout"] == 5.0
    assert captured["request"].headers["Authorization"] == "Splunk private-token"
    assert "private-token" not in payload
    assert json.loads(payload)["event"]["description"] == "safe"
    assert json.loads(payload)["index"] == "sentinelai"


def test_splunk_hec_exports_in_bounded_batches():
    calls = []

    def opener(request, timeout):
        calls.append(request.data.decode("utf-8").count("\n"))
        return FakeResponse()

    adapter = SplunkHECAdapter("http://localhost:8088/services/collector/event", "token", batch_size=2, request_opener=opener)
    summary = adapter.export([{"id": 1}, {"id": 2}, {"id": 3}])

    assert summary.attempted == 3
    assert summary.exported == 3
    assert calls == [2, 1]


@pytest.mark.parametrize(
    "url",
    [
        "ftp://splunk.example/services/collector/event",
        "https://user:pass@splunk.example/services/collector/event",
        "https://splunk.example/services/collector/event?token=secret",
        "https://splunk.example/services/collector/event#secret",
    ],
)
def test_splunk_hec_rejects_unsafe_urls(url):
    with pytest.raises(ValueError):
        SplunkHECAdapter(url, "token")


def test_splunk_hec_provider_failure_does_not_expose_token():
    def opener(_request, timeout):
        assert timeout == 5.0
        return FakeResponse(b"not-json")

    with pytest.raises(IntegrationError, match="invalid JSON") as error:
        SplunkHECAdapter("https://splunk.example/services/collector/event", "secret-token", request_opener=opener).export([{}])
    assert "secret-token" not in str(error.value)


def test_splunk_hec_status_is_non_sensitive():
    status = SplunkHECAdapter(
        "https://splunk.example/services/collector/event",
        "secret-token",
        index="sentinelai",
    ).status()
    assert status == {
        "provider": "splunk",
        "configured": True,
        "index": "sentinelai",
        "source": None,
        "sourcetype": None,
    }
    assert "secret-token" not in str(status)
