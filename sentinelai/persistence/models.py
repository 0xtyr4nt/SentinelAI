"""SQLAlchemy models for normalized events and analyst workflow records."""

from datetime import datetime, timezone

from sqlalchemy import CheckConstraint, Index

from sentinelai.persistence import db


def utc_now() -> datetime:
    """Return a timezone-aware UTC timestamp for a database default."""
    return datetime.now(timezone.utc)


class SecurityEvent(db.Model):
    """A normalized security observation retained for investigation."""

    __tablename__ = "security_events"
    __table_args__ = (
        CheckConstraint(
            "severity IN ('low', 'medium', 'high', 'critical')",
            name="ck_security_events_severity",
        ),
        Index("ix_security_events_source_ip_timestamp", "source_ip", "timestamp"),
    )

    id = db.Column(db.Integer, primary_key=True)
    event_type = db.Column(db.String(100), nullable=False, index=True)
    source_ip = db.Column(db.String(45), nullable=True, index=True)
    destination_ip = db.Column(db.String(45), nullable=True)
    username = db.Column(db.String(255), nullable=True, index=True)
    description = db.Column(db.Text, nullable=False)
    raw_log = db.Column(db.Text, nullable=True)
    severity = db.Column(db.String(20), nullable=False, index=True)
    timestamp = db.Column(db.DateTime(timezone=True), nullable=False, index=True)
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utc_now)


class User(db.Model):
    """An authenticated SentinelAI analyst or administrator."""

    __tablename__ = "users"
    __table_args__ = (
        CheckConstraint("role IN ('analyst', 'admin')", name="ck_users_role"),
    )

    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), nullable=False, unique=True, index=True)
    password_hash = db.Column(db.String(255), nullable=False)
    role = db.Column(db.String(20), nullable=False, default="analyst", index=True)
    is_active = db.Column(db.Boolean, nullable=False, default=True, index=True)
    failed_login_count = db.Column(db.Integer, nullable=False, default=0)
    locked_until = db.Column(db.DateTime(timezone=True), nullable=True)
    last_login_at = db.Column(db.DateTime(timezone=True), nullable=True)
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utc_now)
    updated_at = db.Column(
        db.DateTime(timezone=True), nullable=False, default=utc_now, onupdate=utc_now
    )

    def get_id(self) -> str:
        """Return the identity used by Flask-Login sessions."""
        return str(self.id)

    @property
    def is_authenticated(self) -> bool:
        return True

    @property
    def is_anonymous(self) -> bool:
        return False

    def set_password(self, password: str) -> None:
        from werkzeug.security import generate_password_hash

        self.password_hash = generate_password_hash(password, method="scrypt")

    def check_password(self, password: str) -> bool:
        from werkzeug.security import check_password_hash

        return check_password_hash(self.password_hash, password)


class LoginAttempt(db.Model):
    """Privacy-preserving record used for bounded login throttling."""

    __tablename__ = "login_attempts"
    id = db.Column(db.Integer, primary_key=True)
    username_digest = db.Column(db.String(64), nullable=False, index=True)
    ip_digest = db.Column(db.String(64), nullable=False, index=True)
    succeeded = db.Column(db.Boolean, nullable=False, default=False, index=True)
    attempted_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utc_now, index=True)


class Alert(db.Model):
    """A detection result presented for analyst triage."""

    __tablename__ = "alerts"
    __table_args__ = (
        CheckConstraint(
            "severity IN ('low', 'medium', 'high', 'critical')",
            name="ck_alerts_severity",
        ),
        CheckConstraint(
            "status IN ('new', 'investigating', 'resolved', 'closed')",
            name="ck_alerts_status",
        ),
    )

    id = db.Column(db.Integer, primary_key=True)
    title = db.Column(db.String(255), nullable=False)
    description = db.Column(db.Text, nullable=False)
    severity = db.Column(db.String(20), nullable=False, index=True)
    source_ip = db.Column(db.String(45), nullable=True, index=True)
    status = db.Column(db.String(30), nullable=False, default="new", index=True)
    detection_type = db.Column(db.String(100), nullable=False, index=True)
    rule_id = db.Column(db.String(100), nullable=True, index=True)
    risk_score = db.Column(db.Integer, nullable=True)
    username = db.Column(db.String(255), nullable=True, index=True)
    detected_at = db.Column(db.DateTime(timezone=True), nullable=True, index=True)
    related_event_ids = db.Column(db.JSON, nullable=True)
    dedup_key = db.Column(db.String(255), nullable=True, unique=True, index=True)
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utc_now)
    updated_at = db.Column(
        db.DateTime(timezone=True), nullable=False, default=utc_now, onupdate=utc_now
    )


class Incident(db.Model):
    """A case used to coordinate investigation and resolution."""

    __tablename__ = "incidents"
    __table_args__ = (
        CheckConstraint(
            "severity IN ('low', 'medium', 'high', 'critical')",
            name="ck_incidents_severity",
        ),
        CheckConstraint(
            "status IN ('open', 'investigating', 'resolved', 'closed')",
            name="ck_incidents_status",
        ),
    )

    id = db.Column(db.Integer, primary_key=True)
    title = db.Column(db.String(255), nullable=False)
    description = db.Column(db.Text, nullable=False)
    severity = db.Column(db.String(20), nullable=False, index=True)
    status = db.Column(db.String(30), nullable=False, default="open", index=True)
    assigned_to = db.Column(db.String(255), nullable=True)
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utc_now)
    updated_at = db.Column(
        db.DateTime(timezone=True), nullable=False, default=utc_now, onupdate=utc_now
    )
    resolved_at = db.Column(db.DateTime(timezone=True), nullable=True)


__all__ = ["Alert", "Incident", "LoginAttempt", "SecurityEvent", "User"]
