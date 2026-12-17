"""Stage 04 collector, parser, service, and API tests using simulated data."""

from datetime import datetime, timezone
from types import SimpleNamespace

import pytest

from sentinelai.ingestion.collectors import (
    LinuxLogFileCollector,
    SampleLogCollector,
    WindowsEventLogCollector,
)
from sentinelai.ingestion.models import RawLogEntry
from sentinelai.ingestion.parser import SecurityLogParser
from sentinelai.ingestion.service import IngestionService
from sentinelai.persistence import db
from sentinelai.persistence.models import SecurityEvent
from sentinelai.web import create_app
from tests.conftest import login_client


@pytest.fixture
def database_app():
    application = create_app(
        testing=True,
        config_overrides={"SQLALCHEMY_DATABASE_URI": "sqlite:///:memory:"},
    )
    with application.app_context():
        db.create_all()
        yield application
        db.session.remove()
        db.drop_all()


def test_windows_collector_uses_mocked_records_and_respects_limit():
    records = [
        SimpleNamespace(EventID=4625, SourceName="Microsoft-Windows-Security-Auditing", StringInserts=["failed"], TimeGenerated=datetime.now(timezone.utc), ComputerName="TEST-PC"),
        SimpleNamespace(EventID=4624, SourceName="Microsoft-Windows-Security-Auditing", StringInserts=["success"], TimeGenerated=datetime.now(timezone.utc), ComputerName="TEST-PC"),
    ]
    result = WindowsEventLogCollector(max_events=1, event_reader=lambda: records).collect()
    assert len(result.entries) == 1
    assert result.entries[0].event_id == 4625
    assert result.entries[0].source == "Microsoft-Windows-Security-Auditing"


def test_windows_collector_handles_unavailable_facility(monkeypatch):
    monkeypatch.setitem(__import__("sys").modules, "win32evtlog", None)
    result = WindowsEventLogCollector().collect()
    assert result.entries == ()
    assert "requires pywin32" in result.errors[0]


def test_linux_collector_reads_temporary_sample_file(tmp_path):
    path = tmp_path / "auth.log"
    path.write_text("Mar 12 08:00:00 host sshd: Accepted password for alice from 192.0.2.10\n", encoding="utf-8")
    result = LinuxLogFileCollector([path]).collect()
    assert len(result.entries) == 1
    assert result.entries[0].source == "linux_auth"


def test_linux_collector_handles_missing_file(tmp_path):
    result = LinuxLogFileCollector([tmp_path / "missing.log"]).collect()
    assert result.entries == ()
    assert "not found" in result.errors[0]


def test_sample_collector_reads_only_simulated_records():
    result = SampleLogCollector("sentinelai/ingestion/samples/security.log").collect()
    assert len(result.entries) == 8
    assert all(entry.source == "simulated_sample" for entry in result.entries)


def test_parser_normalizes_successful_login_and_extracts_fields():
    entry = RawLogEntry(
        raw="2026-12-17T10:00:00+05:30 sshd: Accepted password for alice from 192.0.2.10 to 192.0.2.20",
        source="linux_auth",
    )
    event = SecurityLogParser().parse(entry)
    assert event is not None
    assert event.event_type == "authentication_success"
    assert event.severity == "low"
    assert event.username == "alice"
    assert event.source_ip == "192.0.2.10"
    assert event.destination_ip == "192.0.2.20"
    assert event.timestamp.tzinfo == timezone.utc
    assert event.timestamp.hour == 4
    assert event.raw_log == entry.raw


def test_parser_handles_malformed_and_missing_fields():
    parser = SecurityLogParser()
    event, reason = parser.parse_with_reason(RawLogEntry("not a timestamp", "sample"))
    assert event is None
    assert reason == "missing or invalid timestamp"
    event = parser.parse(RawLogEntry("Mar 12 08:00:00 host login: successful login", "sample"))
    assert event is not None
    assert event.source_ip is None
    assert event.username is None


def test_ingestion_service_inserts_batch_and_skips_duplicate(database_app):
    entries = [
        RawLogEntry("2026-12-17T10:00:00Z sshd: Accepted password for alice from 192.0.2.10", "sample"),
        RawLogEntry("malformed", "sample"),
    ]
    service = IngestionService()
    first = service.ingest(entries)
    second = service.ingest(entries[:1])
    assert first.inserted == 1
    assert first.skipped == 1
    assert first.skipped_reasons == ["missing or invalid timestamp"]
    assert second.duplicates == 1
    assert db.session.query(SecurityEvent).count() == 1


def test_database_failure_is_reported_as_a_skip_reason():
    application = create_app(
        testing=True,
        config_overrides={"SQLALCHEMY_DATABASE_URI": "sqlite:///:memory:"},
    )
    with application.app_context():
        summary = IngestionService().ingest(
            (RawLogEntry("2026-12-17T10:00:00Z sshd: Accepted password for alice from 192.0.2.10", "sample"),)
        )
    assert summary.inserted == 0
    assert summary.skipped == 1
    assert summary.errors == ["database insertion failed: OperationalError"]
    assert summary.skipped_reasons == ["database insertion failed: OperationalError"]


def test_sample_ingestion_api_validates_body_and_stores_events(database_app):
    client = login_client(database_app)
    assert client.post("/api/v1/ingestion/sample", data="not-json").status_code == 415
    response = client.post("/api/v1/ingestion/sample", json={})
    assert response.status_code == 201
    payload = response.get_json()
    assert payload["summary"]["inserted"] == 7
    assert payload["summary"]["skipped"] == 1
    assert payload["summary"]["skipped_reasons"] == ["missing or invalid timestamp"]
    assert db.session.query(SecurityEvent).count() == 7


def test_ingestion_status_endpoint_is_safe(database_app):
    response = database_app.test_client().get("/api/v1/ingestion/status")
    assert response.status_code == 200
    assert response.get_json() == {"status": "available", "sample_source": "simulated"}
