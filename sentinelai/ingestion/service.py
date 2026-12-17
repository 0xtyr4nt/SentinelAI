"""Batch ingestion service connecting collectors to SecurityEvent storage."""

from dataclasses import dataclass, field

from sqlalchemy.exc import SQLAlchemyError

from sentinelai.ingestion.models import RawLogEntry
from sentinelai.ingestion.parser import SecurityLogParser
from sentinelai.persistence import db
from sentinelai.persistence.models import SecurityEvent


@dataclass
class IngestionSummary:
    collected: int = 0
    parsed: int = 0
    inserted: int = 0
    duplicates: int = 0
    skipped: int = 0
    errors: list[str] = field(default_factory=list)
    skipped_reasons: list[str] = field(default_factory=list)

    def as_dict(self) -> dict[str, object]:
        return {
            "collected": self.collected,
            "parsed": self.parsed,
            "inserted": self.inserted,
            "duplicates": self.duplicates,
            "skipped": self.skipped,
            "errors": self.errors,
            "skipped_reasons": self.skipped_reasons,
        }


class IngestionService:
    """Parse and persist a batch while isolating malformed records."""

    def __init__(self, parser: SecurityLogParser | None = None) -> None:
        self.parser = parser or SecurityLogParser()

    def ingest(self, entries: list[RawLogEntry] | tuple[RawLogEntry, ...]) -> IngestionSummary:
        summary = IngestionSummary(collected=len(entries))
        for entry in entries:
            event, skip_reason = self.parser.parse_with_reason(entry)
            if event is None:
                summary.skipped += 1
                summary.skipped_reasons.append(skip_reason or "invalid log entry")
                continue
            summary.parsed += 1
            try:
                duplicate = db.session.query(SecurityEvent.id).filter_by(
                    event_type=event.event_type,
                    source_ip=event.source_ip,
                    timestamp=event.timestamp,
                    raw_log=event.raw_log,
                ).first()
                if duplicate is not None:
                    summary.duplicates += 1
                    continue
                db.session.add(SecurityEvent(**event.as_security_event_values()))
                db.session.commit()
                summary.inserted += 1
            except SQLAlchemyError as exc:
                db.session.rollback()
                summary.skipped += 1
                reason = f"database insertion failed: {exc.__class__.__name__}"
                summary.skipped_reasons.append(reason)
                summary.errors.append(reason)
        return summary
