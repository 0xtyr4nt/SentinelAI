"""Sanitized export use cases for optional external integrations."""

from datetime import datetime

from sentinelai.integrations.base import IntegrationAdapter
from sentinelai.integrations.models import ExportSummary
from sentinelai.persistence.models import Alert, SecurityEvent


def _timestamp(value: datetime | None) -> str | None:
    return value.isoformat() if value else None


def serialize_alert(alert: Alert) -> dict[str, object]:
    """Serialize an alert without credentials, sessions, or raw log content."""
    return {
        "record_type": "alert",
        "id": alert.id,
        "title": alert.title,
        "description": alert.description,
        "severity": alert.severity,
        "source_ip": alert.source_ip,
        "username": alert.username,
        "status": alert.status,
        "detection_type": alert.detection_type,
        "rule_id": alert.rule_id,
        "risk_score": alert.risk_score,
        "detected_at": _timestamp(alert.detected_at),
        "related_event_ids": alert.related_event_ids or [],
    }


def serialize_event(event: SecurityEvent) -> dict[str, object]:
    """Serialize an event while deliberately excluding raw_log."""
    return {
        "record_type": "security_event",
        "id": event.id,
        "event_type": event.event_type,
        "source_ip": event.source_ip,
        "destination_ip": event.destination_ip,
        "username": event.username,
        "description": event.description,
        "severity": event.severity,
        "timestamp": _timestamp(event.timestamp),
    }


def export_records(adapter: IntegrationAdapter, records: list[dict[str, object]]) -> ExportSummary:
    """Export already-sanitized records without touching local persistence."""
    return adapter.export(records)
