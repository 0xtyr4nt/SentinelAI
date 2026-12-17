"""Stage 05 rule-based detection tests using isolated simulated events."""

from datetime import datetime, timezone

import pytest

from sentinelai.detection.config import DetectionConfig
from sentinelai.detection.engine import DetectionEngine
from sentinelai.detection.rules import BruteForceRule, PortScanRule
from sentinelai.detection.scoring import ThreatScorer
from sentinelai.persistence import db
from sentinelai.persistence.models import Alert, SecurityEvent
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


def add_events(*events: SecurityEvent) -> None:
    db.session.add_all(events)
    db.session.commit()


def event(event_type: str, minute: int, source_ip: str | None = "192.0.2.10",
          username: str | None = "alice", description: str | None = None) -> SecurityEvent:
    timestamp = datetime(2026, 12, 17, 10, minute, tzinfo=timezone.utc)
    return SecurityEvent(
        event_type=event_type,
        source_ip=source_ip,
        username=username,
        description=description or event_type,
        raw_log=f"{timestamp.isoformat()} {description or event_type} {minute}",
        severity="medium" if event_type != "authentication_success" else "low",
        timestamp=timestamp,
    )


def test_brute_force_rule_requires_five_failed_logins(database_app):
    with database_app.app_context():
        add_events(*(event("authentication_failure", minute) for minute in range(5)))
        findings = BruteForceRule().evaluate(SecurityEvent.query.all(), DetectionConfig(), ThreatScorer())
        assert len(findings) == 1
        assert findings[0].rule_id == "brute_force_login"
        assert findings[0].source_ip == "192.0.2.10"


def test_detection_creates_alerts_and_repeated_runs_are_deduplicated(database_app):
    with database_app.app_context():
        add_events(*(event("authentication_failure", minute) for minute in range(5)))
        first = DetectionEngine().run()
        second = DetectionEngine().run()
        assert first.alerts_created == 2
        assert second.alerts_created == 0
        assert second.duplicates == 2
        assert Alert.query.count() == 2
        assert all(alert.risk_score is not None and alert.rule_id for alert in Alert.query.all())


def test_missing_source_or_username_does_not_trigger_grouped_rules(database_app):
    with database_app.app_context():
        add_events(*(event("authentication_failure", minute, source_ip=None, username=None) for minute in range(6)))
        summary = DetectionEngine().run()
        assert summary.findings == 0
        assert Alert.query.count() == 0


def test_suspicious_ip_rule_detects_repeated_suspicious_events(database_app):
    with database_app.app_context():
        add_events(*(event("suspicious_activity", minute, username=None) for minute in range(3)))
        summary = DetectionEngine().run()
        alert = Alert.query.filter_by(rule_id="suspicious_ip_activity").one()
        assert summary.alerts_created >= 1
        assert alert.detection_type == "suspicious_ip"
        assert alert.severity in {"high", "critical"}


def test_unusual_login_rule_detects_failure_followed_by_success(database_app):
    with database_app.app_context():
        add_events(event("authentication_failure", 0), event("authentication_success", 2))
        summary = DetectionEngine().run()
        assert summary.alerts_created == 1
        assert Alert.query.filter_by(rule_id="unusual_login_sequence").count() == 1


def test_port_scan_rule_requires_distinct_ports(database_app):
    with database_app.app_context():
        add_events(*(event("network_connection", minute, username=None, description=f"connection to port {8000 + minute}") for minute in range(5)))
        findings = PortScanRule().evaluate(SecurityEvent.query.all(), DetectionConfig(), ThreatScorer())
        assert len(findings) == 1
        assert findings[0].category == "port_scan"


def test_empty_database_produces_no_findings(database_app):
    with database_app.app_context():
        summary = DetectionEngine().run()
        assert summary.events_analyzed == 0
        assert summary.findings == 0
        assert summary.alerts_created == 0


def test_database_failure_is_reported(database_app):
    with database_app.app_context():
        db.drop_all()
        summary = DetectionEngine().run()
        assert summary.alerts_created == 0
        assert summary.errors == ["database operation failed: OperationalError"]


def test_detection_and_alert_apis(database_app):
    with database_app.app_context():
        add_events(*(event("authentication_failure", minute) for minute in range(5)))
    client = login_client(database_app)
    assert client.post("/api/v1/detection/run", data="bad").status_code == 415
    response = client.post("/api/v1/detection/run", json={})
    assert response.status_code == 200
    assert response.get_json()["summary"]["alerts_created"] == 2
    training = client.post("/api/v1/detection/statistical/train", json={})
    assert training.status_code == 422
    assert training.get_json()["summary"]["status"] == "insufficient_data"
    listing = client.get("/api/v1/alerts?page=1&per_page=1")
    assert listing.status_code == 200
    assert listing.get_json()["total"] == 2
    assert len(listing.get_json()["items"]) == 1
    alert_id = listing.get_json()["items"][0]["id"]
    detail = client.get(f"/api/v1/alerts/{alert_id}")
    assert detail.status_code == 200
    assert detail.get_json()["risk_score"] is not None
    assert client.get("/api/v1/alerts/99999").status_code == 404
    assert client.get("/api/v1/alerts?page=0").status_code == 400
