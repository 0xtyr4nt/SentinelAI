"""Parsers and normalization rules for supported authentication log records."""

import ipaddress
import re
from datetime import datetime, timezone

from sentinelai.ingestion.models import NormalizedEvent, RawLogEntry

_SYSLOG_PREFIX = re.compile(r"^(?P<stamp>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+(?P<body>.*)$")
_ISO_PREFIX = re.compile(r"^(?P<stamp>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\s+(?P<body>.*)$")
_IP = re.compile(r"(?<![\w:])(?:\d{1,3}\.){3}\d{1,3}(?!\w)|(?<![\w:])[0-9a-fA-F:]{2,39}:[0-9a-fA-F:]+(?!\w)")
_USER = re.compile(r"(?:for|user)\s+(?:invalid user\s+)?(?P<user>[A-Za-z0-9._-]+)", re.IGNORECASE)


class SecurityLogParser:
    """Convert raw supported records into validated, UTC-normalized events."""

    def parse(self, entry: RawLogEntry) -> NormalizedEvent | None:
        event, _ = self.parse_with_reason(entry)
        return event

    def parse_with_reason(self, entry: RawLogEntry) -> tuple[NormalizedEvent | None, str | None]:
        """Parse an entry and return a user-facing reason when it is skipped."""
        raw = entry.raw.strip()
        if not raw or raw.startswith("#"):
            return None, "empty or comment log entry"
        timestamp, body = self._timestamp(raw, entry.timestamp)
        if timestamp is None:
            return None, "missing or invalid timestamp"
        event_type, severity = self._classify(body, entry.event_id)
        addresses = [address for address in _IP.findall(body) if self._valid_ip(address)]
        username_match = _USER.search(body)
        username = username_match.group("user") if username_match else None
        destination = self._destination(body, addresses)
        source = next((address for address in addresses if address != destination), None)
        return NormalizedEvent(
            event_type=event_type,
            source_ip=source,
            destination_ip=destination,
            username=username,
            description=body,
            raw_log=entry.raw,
            severity=severity,
            timestamp=timestamp,
        ), None

    @staticmethod
    def _timestamp(raw: str, supplied: datetime | None) -> tuple[datetime | None, str]:
        if supplied is not None:
            value = supplied if supplied.tzinfo else supplied.replace(tzinfo=timezone.utc)
            return value.astimezone(timezone.utc), raw
        for pattern in (_ISO_PREFIX, _SYSLOG_PREFIX):
            match = pattern.match(raw)
            if not match:
                continue
            stamp = match.group("stamp")
            try:
                if pattern is _SYSLOG_PREFIX:
                    year = datetime.now(timezone.utc).year
                    parsed = datetime.strptime(f"{year} {stamp}", "%Y %b %d %H:%M:%S")
                    parsed = parsed.replace(tzinfo=timezone.utc)
                else:
                    parsed = datetime.fromisoformat(stamp.replace("Z", "+00:00"))
                    parsed = parsed.replace(tzinfo=parsed.tzinfo or timezone.utc).astimezone(timezone.utc)
                return parsed, match.group("body")
            except ValueError:
                return None, raw
        return None, raw

    @staticmethod
    def _classify(body: str, event_id: int | None) -> tuple[str, str]:
        lowered = body.lower()
        if event_id == 4624 or "accepted " in lowered or "successful login" in lowered:
            return "authentication_success", "low"
        if event_id == 4625 or "failed password" in lowered or "authentication failure" in lowered:
            return "authentication_failure", "medium"
        if event_id in (4648, 4672) or "suspicious" in lowered or "unusual connection" in lowered:
            return "suspicious_activity", "high"
        if "connection" in lowered or "connect" in lowered:
            return "network_connection", "medium"
        return "security_event", "low"

    @staticmethod
    def _valid_ip(value: str) -> bool:
        try:
            ipaddress.ip_address(value)
            return True
        except ValueError:
            return False

    @staticmethod
    def _destination(body: str, addresses: list[str]) -> str | None:
        match = re.search(r"(?:to|destination)[=: ]+(\S+)", body, re.IGNORECASE)
        if match and SecurityLogParser._valid_ip(match.group(1)):
            return match.group(1)
        return addresses[1] if len(addresses) > 1 else None
