"""Detection orchestration and Alert persistence."""

from dataclasses import dataclass, field

from sqlalchemy.exc import IntegrityError, SQLAlchemyError

from sentinelai.detection.config import DetectionConfig
from sentinelai.detection.rules import DEFAULT_RULES, DetectionFinding, DetectionRule
from sentinelai.detection.scoring import ThreatScorer
from sentinelai.detection.statistical import StatisticalDetector
from sentinelai.persistence import db
from sentinelai.persistence.models import Alert, SecurityEvent


@dataclass
class DetectionSummary:
    events_analyzed: int = 0
    findings: int = 0
    alerts_created: int = 0
    duplicates: int = 0
    errors: list[str] = field(default_factory=list)
    statistical_status: str = "not_run"
    statistical_reason: str | None = None
    statistical_findings: int = 0

    def as_dict(self) -> dict[str, object]:
        return self.__dict__.copy()


class DetectionEngine:
    """Run configured rules against stored events and persist new alerts."""

    def __init__(self, config: DetectionConfig | None = None,
                 rules: tuple[DetectionRule, ...] = DEFAULT_RULES,
                 statistical_detector: StatisticalDetector | None = None) -> None:
        self.config = config or DetectionConfig()
        self.rules = rules
        self.scorer = ThreatScorer()
        self.statistical_detector = statistical_detector

    def run(self) -> DetectionSummary:
        summary = DetectionSummary()
        try:
            events = SecurityEvent.query.order_by(SecurityEvent.timestamp, SecurityEvent.id).all()
            summary.events_analyzed = len(events)
            findings: list[DetectionFinding] = []
            for rule in self.rules:
                findings.extend(rule.evaluate(events, self.config, self.scorer))
            if self.statistical_detector is not None:
                statistical = self.statistical_detector.detect(events, self.config)
                summary.statistical_status = statistical.status
                summary.statistical_reason = statistical.reason
                summary.statistical_findings = len(statistical.findings)
                findings.extend(statistical.findings)
            summary.findings = len(findings)
            for finding in findings:
                existing = Alert.query.filter_by(dedup_key=finding.dedup_key).first()
                if existing is not None:
                    summary.duplicates += 1
                    continue
                try:
                    with db.session.begin_nested():
                        db.session.add(Alert(
                            title=finding.title,
                            description=finding.description,
                            severity=finding.severity,
                            source_ip=finding.source_ip,
                            username=finding.username,
                            status="new",
                            detection_type=finding.category,
                            rule_id=finding.rule_id,
                            risk_score=finding.risk_score,
                            detected_at=finding.detected_at,
                            related_event_ids=finding.event_ids,
                            dedup_key=finding.dedup_key,
                        ))
                        db.session.flush()
                except IntegrityError:
                    summary.duplicates += 1
                    continue
                summary.alerts_created += 1
            db.session.commit()
        except SQLAlchemyError as exc:
            db.session.rollback()
            summary.errors.append(f"database operation failed: {exc.__class__.__name__}")
            summary.alerts_created = 0
        return summary
