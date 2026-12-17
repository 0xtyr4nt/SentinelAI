"""Stage 10 integration adapter, sanitization, and authorization tests."""

from datetime import datetime, timezone

import pytest

from sentinelai.integrations.elasticsearch import ElasticsearchAdapter
from sentinelai.integrations.export_service import serialize_alert, serialize_event
from sentinelai.integrations.models import ExportSummary, IntegrationError
from sentinelai.persistence import db
from sentinelai.persistence.models import Alert, SecurityEvent, User
from sentinelai.web import create_app


class FakeResponse:
    def __init__(self, body: bytes = b'{"errors": false}'):
        self.body = body

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return False

    def read(self):
        return self.body


@pytest.fixture
def app():
    application = create_app(
        testing=True,
        config_overrides={"SQLALCHEMY_DATABASE_URI": "sqlite:///:memory:"},
    )
    with application.app_context():
        db.create_all()
    yield application
    with application.app_context():
        db.session.remove()
        db.drop_all()


def add_user(role="admin", username="admin", password="admin-password-123"):
    user = User(username=username, role=role)
    user.set_password(password)
    db.session.add(user)
    db.session.commit()


def add_alert() -> Alert:
    alert = Alert(
        title="Test anomaly",
        description="Controlled test alert",
        severity="high",
        status="new",
        detection_type="statistical_anomaly",
        rule_id="statistical_isolation_forest",
        detected_at=datetime.now(timezone.utc),
        related_event_ids=[1],
    )
    db.session.add(alert)
    db.session.commit()
    return alert


def login(client, username="admin", password="admin-password-123"):
    return client.post("/login", data={"username": username, "password": password})


def test_elasticsearch_bulk_export_uses_mocked_endpoint_without_secret_payload():
    captured = {}

    def opener(request, timeout):
        captured["request"] = request
        captured["timeout"] = timeout
        return FakeResponse()

    adapter = ElasticsearchAdapter(
        "http://localhost:9200",
        "sentinelai-alerts",
        api_key="secret-token",
        request_opener=opener,
    )
    summary = adapter.export([{"record_type": "alert", "id": 1, "description": "safe"}])
    payload = captured["request"].data.decode("utf-8")
    assert summary.exported == 1
    assert captured["timeout"] == 5.0
    assert "secret-token" not in payload
    assert captured["request"].headers["Authorization"] == "ApiKey secret-token"
    assert "_bulk" in captured["request"].full_url


def test_serializers_exclude_raw_log_and_session_secrets(app):
    with app.app_context():
        event = SecurityEvent(
            event_type="authentication_success",
            description="accepted",
            raw_log="password=secret session=private",
            severity="low",
            timestamp=datetime.now(timezone.utc),
        )
        alert = add_alert()
        assert "raw_log" not in serialize_event(event)
        assert "password" not in str(serialize_event(event))
        assert "session" not in str(serialize_alert(alert)).lower()


def test_integrations_are_disabled_by_default_and_admin_only(app):
    with app.app_context():
        add_user()
        add_user(role="analyst", username="analyst", password="analyst-password-123")
    admin_client = app.test_client()
    assert login(admin_client).status_code == 302
    assert admin_client.get("/api/v1/integrations/status").get_json()["configured"] is False
    assert admin_client.post("/api/v1/integrations/export", json={"resource": "alerts", "ids": [1]}).status_code == 503
    analyst_client = app.test_client()
    assert login(analyst_client, "analyst", "analyst-password-123").status_code == 302
    assert analyst_client.get("/api/v1/integrations/status").status_code == 403
    assert analyst_client.post("/api/v1/integrations/export", json={"resource": "alerts", "ids": [1]}).status_code == 403


def test_admin_export_uses_mocked_adapter_and_preserves_local_records(app, monkeypatch):
    with app.app_context():
        add_user()
        alert = add_alert()
        alert_id = alert.id

    class FakeAdapter:
        def status(self):
            return {"provider": "elasticsearch", "configured": True, "index": "test"}

        def export(self, records):
            assert records[0]["record_type"] == "alert"
            assert "raw_log" not in records[0]
            return ExportSummary(provider="elasticsearch", attempted=1, exported=1)

    monkeypatch.setattr("sentinelai.api.integrations._adapter", lambda: FakeAdapter())
    client = app.test_client()
    assert login(client).status_code == 302
    response = client.post("/api/v1/integrations/export", json={"resource": "alerts", "ids": [alert_id]})
    assert response.status_code == 200
    assert response.get_json()["summary"]["exported"] == 1
    with app.app_context():
        assert Alert.query.count() == 1


def test_external_export_failure_does_not_change_local_records(app, monkeypatch):
    with app.app_context():
        add_user()
        alert = add_alert()
        alert_id = alert.id

    class FailingAdapter:
        def export(self, _records):
            raise IntegrationError("provider unavailable")

    monkeypatch.setattr("sentinelai.api.integrations._adapter", lambda: FailingAdapter())
    client = app.test_client()
    login(client)
    response = client.post("/api/v1/integrations/export", json={"resource": "alerts", "ids": [alert_id]})
    assert response.status_code == 502
    with app.app_context():
        assert Alert.query.count() == 1
