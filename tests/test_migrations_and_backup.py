"""Additive migration and backup preservation tests."""

import sqlite3

from sentinelai.persistence import db
from sentinelai.persistence.models import Alert, SecurityEvent, User
from sentinelai.security.backup import backup_sqlite_database
from sentinelai.web import create_app


def test_additive_schema_creation_preserves_existing_records(tmp_path):
    database = tmp_path / "sentinelai.db"
    app = create_app(testing=True, config_overrides={"SQLALCHEMY_DATABASE_URI": f"sqlite:///{database}"})
    with app.app_context():
        db.create_all()
        user = User(username="preserved-admin", role="admin")
        user.set_password("test-password-123")
        alert = Alert(title="Preserved", description="Existing", severity="low", status="new", detection_type="test")
        event = SecurityEvent(event_type="security_event", description="Existing", severity="low", timestamp=db.func.current_timestamp())
        db.session.add_all([user, alert, event])
        db.session.commit()
        before = (User.query.count(), Alert.query.count(), SecurityEvent.query.count())
        db.create_all()
        after = (User.query.count(), Alert.query.count(), SecurityEvent.query.count())
        assert before == after == (1, 1, 1)


def test_sqlite_backup_can_be_restored_without_data_loss(tmp_path):
    source = tmp_path / "source.db"
    backup = tmp_path / "backup.db"
    with sqlite3.connect(source) as connection:
        connection.execute("CREATE TABLE records (value TEXT NOT NULL)")
        connection.execute("INSERT INTO records VALUES ('preserved')")
        connection.commit()
    backup_sqlite_database(source, backup)
    with sqlite3.connect(backup) as connection:
        assert connection.execute("SELECT value FROM records").fetchone() == ("preserved",)
