"""Deterministic risk scoring and severity bands."""

from dataclasses import dataclass


@dataclass(frozen=True)
class ThreatScore:
    """An explainable score and its configured severity band."""

    value: int
    severity: str
    reason: str


class ThreatScorer:
    """Map rule evidence to a bounded heuristic score."""

    def score(self, base: int, evidence_count: int, reason: str) -> ThreatScore:
        value = min(100, max(0, base + max(0, evidence_count - 1) * 5))
        if value >= 75:
            severity = "critical"
        elif value >= 50:
            severity = "high"
        elif value >= 25:
            severity = "medium"
        else:
            severity = "low"
        return ThreatScore(value=value, severity=severity, reason=reason)
