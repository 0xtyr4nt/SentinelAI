"""Stage 03 database and persistence tests."""

from datetime import datetime, timezone

import pytest
from sqlalchemy.exc import IntegrityError

from sentinelai.persistence import db
from sentinelai.persistence.models import Alert, Incident, SecurityEvent
from sentinelai.web import create_app


@pytest.fixture
def app():
    application = create_app(
        testing=True,
        config_overrides={"SQLALCHEMY_DATABASE_URI": "sqlite:///:memory:"},
    )
    with application.app_context():
        db.create_all()
        yield application
        db.session.remove()
        db.drop_all()


def test_database_initializes_with_in_memory_sqlite(app):
    assert app.extensions["sqlalchemy"] is not None


def test_security_event_can_be_created_and_retrieved(app):
    event = SecurityEvent(
        event_type="failed_login",
        source_ip="192.0.2.10",
        description="Repeated failed login attempts",
        raw_log="example log line",
        severity="high",
        timestamp=datetime.now(timezone.utc),
    )
    db.session.add(event)
    db.session.commit()

    retrieved = db.session.get(SecurityEvent, event.id)
    assert retrieved is not None
    assert retrieved.event_type == "failed_login"


def test_alert_can_be_created_and_retrieved(app):
    alert = Alert(
        title="Brute-force indicator",
        description="Multiple failed logins from one source",
        severity="high",
        status="new",
        detection_type="brute_force",
    )
    db.session.add(alert)
    db.session.commit()

    assert db.session.get(Alert, alert.id).detection_type == "brute_force"


def test_incident_can_be_created_and_retrieved(app):
    incident = Incident(
        title="Credential attack investigation",
        description="Investigate related authentication alerts",
        severity="critical",
        status="open",
        assigned_to="analyst@example.test",
    )
    db.session.add(incident)
    db.session.commit()

    assert db.session.get(Incident, incident.id).status == "open"


@pytest.mark.parametrize(
    "model, values",
    [
        (SecurityEvent, {"description": "missing event type", "severity": "low", "timestamp": datetime.now(timezone.utc)}),
        (Alert, {"description": "missing title", "severity": "low", "detection_type": "rule"}),
        (Incident, {"description": "missing title", "severity": "low"}),
    ],
)
def test_required_fields_are_enforced(app, model, values):
    db.session.add(model(**values))
    with pytest.raises(IntegrityError):
        db.session.commit()
    db.session.rollback()


def test_health_endpoint_still_works_with_database_extension(app):
    response = app.test_client().get("/api/v1/health")
    assert response.status_code == 200
