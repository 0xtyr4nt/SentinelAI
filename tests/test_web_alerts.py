"""Stage 07 read-only analyst alert page tests."""

from datetime import datetime, timezone

import pytest

from sentinelai.persistence import db
from sentinelai.persistence.models import Alert
from sentinelai.web import create_app
from tests.conftest import login_client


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


def add_alert(title: str, alert_id: int | None = None) -> Alert:
    alert = Alert(
        title=title,
        description="Repeated authentication activity",
        severity="high",
        source_ip="192.0.2.10",
        username="analyst",
        status="new",
        detection_type="brute_force",
        rule_id="brute_force_login",
        risk_score=75,
        detected_at=datetime(2026, 12, 17, 10, 0, tzinfo=timezone.utc),
        related_event_ids=[1, 2, 3],
    )
    if alert_id is not None:
        alert.id = alert_id
    db.session.add(alert)
    db.session.commit()
    return alert


def test_alert_routes_are_registered_in_application(app):
    routes = {rule.rule for rule in app.url_map.iter_rules()}
    assert "/alerts" in routes
    assert "/alerts/<int:alert_id>" in routes


def test_alert_page_has_professional_empty_state(app):
    response = login_client(app).get("/alerts")
    assert response.status_code == 200
    assert b"No alerts to review" in response.data
    assert b"LOCAL SOC / ALERT CONSOLE" in response.data
    assert b"soc.css" in response.data


def test_alert_list_is_paginated_and_escapes_untrusted_content(app):
    with app.app_context():
        add_alert("<script>alert('x')</script>")
        add_alert("Second alert")
        add_alert("Third alert")
    client = login_client(app)
    response = client.get("/alerts?page=1&per_page=2")
    assert response.status_code == 200
    assert b"Third alert" in response.data
    assert b"Second alert" in response.data
    assert b"&lt;script&gt;" not in response.data
    assert b"Next" in response.data
    assert b"2 shown" in response.data

    second_page = client.get("/alerts?page=2&per_page=2")
    assert second_page.status_code == 200
    assert b"&lt;script&gt;alert(&#39;x&#39;)&lt;/script&gt;" in second_page.data
    assert b"<script>" not in second_page.data


def test_alert_detail_shows_context_without_raw_log(app):
    with app.app_context():
        alert = add_alert("Brute-force activity")
        alert.raw_log = "sensitive raw content should not be rendered"
        db.session.commit()
        alert_id = alert.id
    response = login_client(app).get(f"/alerts/{alert_id}")
    assert response.status_code == 200
    assert b"Brute-force activity" in response.data
    assert b"Risk score" in response.data
    assert b"Event #1" in response.data
    assert b"sensitive raw content" not in response.data


def test_alert_pages_validate_pagination_and_missing_records(app):
    client = login_client(app)
    assert client.get("/alerts?page=0").status_code == 400
    assert client.get("/alerts?per_page=101").status_code == 400
    assert client.get("/alerts?page=abc").status_code == 400
    assert client.get("/alerts/99999").status_code == 404
