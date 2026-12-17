"""Internal data-transfer objects used by the ingestion pipeline."""

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any


@dataclass(frozen=True)
class RawLogEntry:
    """One unmodified log record returned by a collector."""

    raw: str
    source: str
    event_id: int | None = None
    timestamp: datetime | None = None
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class NormalizedEvent:
    """A validated event shaped for the SecurityEvent persistence model."""

    event_type: str
    source_ip: str | None
    destination_ip: str | None
    username: str | None
    description: str
    raw_log: str
    severity: str
    timestamp: datetime

    def as_security_event_values(self) -> dict[str, Any]:
        """Return values accepted by the SecurityEvent model."""
        return {
            "event_type": self.event_type,
            "source_ip": self.source_ip,
            "destination_ip": self.destination_ip,
            "username": self.username,
            "description": self.description,
            "raw_log": self.raw_log,
            "severity": self.severity,
            "timestamp": self.timestamp,
        }
