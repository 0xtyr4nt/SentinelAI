"""Shared feature extraction for training and prediction."""

import ipaddress
from collections.abc import Mapping, Sequence
from typing import Any

import pandas as pd

from sentinelai.ml.dataset import FEATURE_COLUMNS


def _value(event: Any, name: str, default: Any = None) -> Any:
    if isinstance(event, Mapping):
        return event.get(name, default)
    return getattr(event, name, default)


def _private_ip(value: str | None) -> int:
    if not value:
        return 0
    try:
        address = ipaddress.ip_address(value)
        return int(address.is_private or address.is_loopback)
    except ValueError:
        return 0


class FeatureExtractor:
    """Convert normalized event objects into non-identifying model features."""

    def event_to_record(self, event: Any) -> dict[str, Any]:
        event_type = str(_value(event, "event_type", "unknown") or "unknown")
        description = str(_value(event, "description", _value(event, "raw_log", "")) or "")
        severity = str(_value(event, "severity", "low") or "low")
        username = _value(event, "username")
        outcome = "failure" if "failure" in event_type or "failed" in description.lower() else "success" if "success" in event_type or "accepted" in description.lower() else "unknown"
        failed_count = _value(event, "failed_login_count", 1 if outcome == "failure" else 0)
        frequency = _value(event, "event_frequency", 1)
        return {
            "event_type": event_type,
            "description": description,
            "severity": severity,
            "username_present": int(bool(username)),
            "source_ip_private": _private_ip(_value(event, "source_ip")),
            "failed_login_count": failed_count,
            "event_frequency": frequency,
            "auth_outcome": outcome,
        }

    def to_frame(self, events: Sequence[Any] | pd.DataFrame) -> pd.DataFrame:
        if isinstance(events, pd.DataFrame):
            return events.reindex(columns=FEATURE_COLUMNS).copy()
        return pd.DataFrame([self.event_to_record(event) for event in events], columns=FEATURE_COLUMNS)
