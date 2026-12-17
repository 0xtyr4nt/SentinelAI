"""Structured security audit logging with recursive secret redaction."""

from __future__ import annotations

import json
import logging
from datetime import datetime, timezone
from typing import Any


audit_logger = logging.getLogger("sentinelai.security.audit")
_SENSITIVE = {"password", "password_hash", "token", "secret", "authorization", "cookie", "csrf", "raw_log"}


def _safe(value: Any, key: str = "") -> Any:
    if key.lower() in _SENSITIVE or any(marker in key.lower() for marker in ("token", "secret", "password", "cookie")):
        return "[REDACTED]"
    if isinstance(value, dict):
        return {str(name): _safe(item, str(name)) for name, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_safe(item, key) for item in value]
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    return str(value)


def audit_event(event: str, outcome: str, **fields: Any) -> None:
    """Emit one JSON audit record without accepting secrets into log output."""
    record = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "event": event,
        "outcome": outcome,
        **_safe(fields),
    }
    audit_logger.info(json.dumps(record, separators=(",", ":"), sort_keys=True))
