"""Database-backed login throttling without trusting spoofed proxy headers."""

from __future__ import annotations

import hashlib
from datetime import datetime, timedelta, timezone

from flask import current_app, request

from sentinelai.persistence.models import LoginAttempt


def _digest(value: str) -> str:
    pepper = str(current_app.config.get("AUTH_RATE_LIMIT_PEPPER", ""))
    return hashlib.sha256(f"{pepper}:{value}".encode("utf-8")).hexdigest()


def _client_address() -> str:
    """Use the direct socket address; untrusted forwarded headers are ignored."""
    return request.remote_addr or "unknown"


def _cutoff() -> datetime:
    return datetime.now(timezone.utc) - timedelta(seconds=current_app.config["AUTH_RATE_LIMIT_WINDOW_SECONDS"])


def login_keys(username: str) -> tuple[str, str]:
    return _digest(username.strip().lower()), _digest(_client_address())


def is_ip_throttled(ip_digest: str) -> bool:
    return LoginAttempt.query.filter(
        LoginAttempt.ip_digest == ip_digest,
        LoginAttempt.succeeded.is_(False),
        LoginAttempt.attempted_at >= _cutoff(),
    ).count() >= current_app.config["AUTH_IP_FAILURE_LIMIT"]


def distinct_account_ips(username_digest: str) -> int:
    return LoginAttempt.query.with_entities(LoginAttempt.ip_digest).filter(
        LoginAttempt.username_digest == username_digest,
        LoginAttempt.succeeded.is_(False),
        LoginAttempt.attempted_at >= _cutoff(),
    ).distinct().count()


def record_attempt(username_digest: str, ip_digest: str, succeeded: bool) -> None:
    session = current_app.extensions["sqlalchemy"].session
    session.query(LoginAttempt).filter(
        LoginAttempt.attempted_at < _cutoff(),
    ).delete(synchronize_session=False)
    session.add(LoginAttempt(
        username_digest=username_digest,
        ip_digest=ip_digest,
        succeeded=succeeded,
    ))
