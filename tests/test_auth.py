"""Stage 08 authentication, session, rate-limit, and authorization tests."""

from datetime import datetime, timezone

import pytest

from sentinelai.persistence import db
from sentinelai.persistence.models import LoginAttempt, User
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
    with application.app_context():
        db.session.remove()
        db.drop_all()


def add_user(role="analyst", username="alice", password="correct-password-123"):
    user = User(username=username, role=role)
    user.set_password(password)
    db.session.add(user)
    db.session.commit()
    return user


def login(client, username="alice", password="correct-password-123"):
    return client.post("/login", data={"username": username, "password": password})


def test_password_is_hashed_and_login_succeeds(app):
    with app.app_context():
        user = add_user()
        assert user.password_hash != "correct-password-123"
        assert user.password_hash.startswith("scrypt:")
    client = app.test_client()
    response = login(client)
    assert response.status_code == 302
    assert client.get("/alerts").status_code == 200


def test_login_and_logout_routes_are_registered(app):
    routes = {rule.rule for rule in app.url_map.iter_rules()}
    assert "/login" in routes
    assert "/logout" in routes
    assert app.test_client().get("/login").status_code == 200


def test_logout_clears_dashboard_session(app):
    with app.app_context():
        add_user()
    client = app.test_client()
    assert login(client).status_code == 302
    assert client.get("/alerts").status_code == 200
    assert client.post("/logout").status_code == 302
    assert client.get("/alerts").status_code == 302


def test_dashboard_view_mode_reflects_authenticated_role(app):
    with app.app_context():
        add_user(role="admin")
    admin_client = app.test_client()
    assert login(admin_client).status_code == 302
    admin_body = admin_client.get("/alerts").data
    assert b"ADMIN" in admin_body
    assert b"ANALYST" not in admin_body


def test_invalid_credentials_do_not_reveal_account_state(app):
    with app.app_context():
        add_user()
    response = login(app.test_client(), password="wrong-password")
    assert response.status_code == 401
    assert b"Invalid username or password" in response.data
    assert b"password_hash" not in response.data


def test_unauthenticated_html_and_api_requests_are_rejected(app):
    client = app.test_client()
    assert client.get("/alerts").status_code == 302
    assert client.get("/api/v1/alerts").status_code == 401
    assert client.post("/api/v1/detection/run", json={}).status_code == 401


def test_analyst_cannot_run_admin_operation_but_admin_can(app):
    with app.app_context():
        user = add_user(role="analyst")
        user_id = user.id
    client = app.test_client()
    assert login(client).status_code == 302
    assert client.post("/api/v1/detection/run", json={}).status_code == 403

    with app.app_context():
        user = db.session.get(User, user_id)
        user.role = "admin"
        db.session.commit()
    client.post("/logout")
    assert login(client).status_code == 302
    assert client.post("/api/v1/detection/run", json={}).status_code == 200


def test_analyst_cannot_train_statistical_model(app):
    with app.app_context():
        add_user(role="analyst")
    client = app.test_client()
    assert login(client).status_code == 302
    assert client.post("/api/v1/detection/statistical/train", json={}).status_code == 403


def test_repeated_failures_from_one_ip_are_throttled_without_locking_account(app):
    with app.app_context():
        user = add_user()
        user_id = user.id
    client = app.test_client()
    for _ in range(5):
        assert login(client, password="wrong-password").status_code == 401
    with app.app_context():
        user = db.session.get(User, user_id)
        assert user.locked_until is None
        assert user.failed_login_count == 5
    assert login(client).status_code == 302


def test_failures_from_multiple_ips_lock_account(app):
    with app.app_context():
        user = add_user()
        user_id = user.id
    for address in ("198.51.100.10", "198.51.100.11"):
        for _ in range(3):
            response = app.test_client().post(
                "/login",
                data={"username": "alice", "password": "wrong-password"},
                environ_base={"REMOTE_ADDR": address},
            )
            assert response.status_code == 401
    with app.app_context():
        assert db.session.get(User, user_id).locked_until is not None


def test_forwarded_ip_headers_cannot_bypass_ip_throttle(app):
    with app.app_context():
        add_user()
    client = app.test_client()
    for index in range(10):
        response = client.post(
            "/login",
            data={"username": "alice", "password": "wrong-password"},
            headers={"X-Forwarded-For": f"203.0.113.{index + 1}"},
        )
        assert response.status_code == 401
    with app.app_context():
        assert LoginAttempt.query.count() == 10


def test_inactive_user_is_rejected(app):
    with app.app_context():
        user = add_user()
        user.is_active = False
        db.session.commit()
    assert login(app.test_client()).status_code == 401


def test_login_redirect_rejects_external_next_url(app):
    with app.app_context():
        add_user()
    client = app.test_client()
    response = client.post(
        "/login?next=https://evil.example/steal",
        data={"username": "alice", "password": "correct-password-123"},
    )
    assert response.status_code == 302
    assert response.location.endswith("/alerts")


def test_csrf_is_required_when_enabled(app):
    app.config["WTF_CSRF_ENABLED"] = True
    with app.app_context():
        add_user()
    response = login(app.test_client())
    assert response.status_code == 400
