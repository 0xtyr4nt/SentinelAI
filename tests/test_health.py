"""Stage 02 tests for the Flask application factory and health route."""

import pytest
from flask import Flask

from sentinelai.web import create_app


@pytest.fixture
def client():
    app = create_app(testing=True)
    return app.test_client()


def test_flask_application_initializes_successfully() -> None:
    app = create_app(testing=True)
    assert isinstance(app, Flask)
    assert app.testing is True
    assert "health" in app.blueprints


def test_health_endpoint_returns_http_200(client) -> None:
    response = client.get("/api/v1/health")
    assert response.status_code == 200


def test_health_response_status_is_healthy(client) -> None:
    payload = client.get("/api/v1/health").get_json()
    assert payload["status"] == "healthy"


def test_health_response_application_is_sentinelai(client) -> None:
    payload = client.get("/api/v1/health").get_json()
    assert payload["application"] == "SentinelAI"


def test_health_response_version_is_current(client) -> None:
    payload = client.get("/api/v1/health").get_json()
    assert payload["version"] == "0.1.0"


def test_unknown_api_route_returns_http_404(client) -> None:
    response = client.get("/api/v1/not-a-route")
    assert response.status_code == 404
