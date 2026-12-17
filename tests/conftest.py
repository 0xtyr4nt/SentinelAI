"""Shared authentication helpers for isolated application tests."""

from sentinelai.persistence import db
from sentinelai.persistence.models import User


def login_client(app, username="test-admin", role="admin"):
    """Create an isolated test user and return an authenticated client."""
    with app.app_context():
        db.create_all()
        user = User.query.filter_by(username=username).first()
        if user is None:
            user = User(username=username, role=role)
            user.set_password("test-password-123")
            db.session.add(user)
            db.session.commit()
    client = app.test_client()
    response = client.post("/login", data={"username": username, "password": "test-password-123"})
    assert response.status_code == 302
    return client
