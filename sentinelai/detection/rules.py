"""Independently testable deterministic detection rules."""

import re
from abc import ABC, abstractmethod
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from typing import Iterable

from sentinelai.detection.config import DetectionConfig
from sentinelai.detection.scoring import ThreatScorer
from sentinelai.persistence.models import SecurityEvent


class DetectionFinding:
    """A rule result ready for conversion to an Alert record."""

    def __init__(self, rule_id: str, category: str, title: str, description: str,
                 risk_score: int, severity: str, source_ip: str | None,
                 username: str | None, detected_at: datetime, event_ids: list[int]) -> None:
        self.rule_id = rule_id
        self.category = category
        self.title = title
        self.description = description
        self.risk_score = risk_score
        self.severity = severity
        self.source_ip = source_ip
        self.username = username
        self.detected_at = detected_at
        self.event_ids = event_ids
        joined_ids = ",".join(str(event_id) for event_id in event_ids)
        self.dedup_key = f"{rule_id}|{source_ip or '-'}|{username or '-'}|{joined_ids}"


def _utc(value: datetime) -> datetime:
    return (value if value.tzinfo else value.replace(tzinfo=timezone.utc)).astimezone(timezone.utc)


def _windows(events: list[SecurityEvent], window: timedelta, threshold: int) -> Iterable[list[SecurityEvent]]:
    ordered = sorted(events, key=lambda event: _utc(event.timestamp))
    for start in range(0, len(ordered) - threshold + 1):
        candidate = ordered[start : start + threshold]
        if _utc(candidate[-1].timestamp) - _utc(candidate[0].timestamp) <= window:
            yield candidate


def _failed(events: Iterable[SecurityEvent]) -> list[SecurityEvent]:
    return [event for event in events if event.event_type == "authentication_failure"]


class DetectionRule(ABC):
    rule_id: str

    @abstractmethod
    def evaluate(self, events: list[SecurityEvent], config: DetectionConfig,
                 scorer: ThreatScorer) -> list[DetectionFinding]:
        raise NotImplementedError


class BruteForceRule(DetectionRule):
    rule_id = "brute_force_login"

    def evaluate(self, events, config, scorer):
        groups: dict[str, list[SecurityEvent]] = defaultdict(list)
        for event in _failed(events):
            if event.source_ip:
                groups[event.source_ip].append(event)
        findings = []
        for source_ip, group in groups.items():
            for window in _windows(group, config.brute_force_window, config.brute_force_threshold):
                score = scorer.score(55, len(window), f"{len(window)} failed logins from {source_ip} within five minutes")
                findings.append(DetectionFinding(self.rule_id, "brute_force", "Brute-force login activity", score.reason,
                                                 score.value, score.severity, source_ip, None,
                                                 _utc(window[-1].timestamp), [event.id for event in window]))
                break
        return findings


class MultipleFailedLoginRule(DetectionRule):
    rule_id = "multiple_failed_logins"

    def evaluate(self, events, config, scorer):
        groups: dict[tuple[str, str], list[SecurityEvent]] = defaultdict(list)
        for event in _failed(events):
            if event.source_ip and event.username:
                groups[(event.source_ip, event.username)].append(event)
        findings = []
        for (source_ip, username), group in groups.items():
            for window in _windows(group, config.multiple_failed_window, config.multiple_failed_threshold):
                score = scorer.score(40, len(window), f"{len(window)} failed logins for {username} from {source_ip}")
                findings.append(DetectionFinding(self.rule_id, "authentication_failure", "Repeated failed login activity",
                                                 score.reason, score.value, score.severity, source_ip, username,
                                                 _utc(window[-1].timestamp), [event.id for event in window]))
                break
        return findings


class SuspiciousIPRule(DetectionRule):
    rule_id = "suspicious_ip_activity"

    def evaluate(self, events, config, scorer):
        groups: dict[str, list[SecurityEvent]] = defaultdict(list)
        for event in events:
            if event.source_ip and event.event_type == "suspicious_activity":
                groups[event.source_ip].append(event)
        findings = []
        for source_ip, group in groups.items():
            for window in _windows(group, config.suspicious_ip_window, config.suspicious_ip_threshold):
                score = scorer.score(50, len(window), f"{len(window)} suspicious events associated with {source_ip}")
                findings.append(DetectionFinding(self.rule_id, "suspicious_ip", "Repeated suspicious IP activity",
                                                 score.reason, score.value, score.severity, source_ip, None,
                                                 _utc(window[-1].timestamp), [event.id for event in window]))
                break
        return findings


class UnusualLoginRule(DetectionRule):
    rule_id = "unusual_login_sequence"

    def evaluate(self, events, config, scorer):
        groups: dict[tuple[str, str], list[SecurityEvent]] = defaultdict(list)
        for event in events:
            if event.source_ip and event.username and event.event_type in {"authentication_failure", "authentication_success"}:
                groups[(event.source_ip, event.username)].append(event)
        findings = []
        for (source_ip, username), group in groups.items():
            ordered = sorted(group, key=lambda event: _utc(event.timestamp))
            for failed, success in zip(ordered, ordered[1:]):
                if (failed.event_type == "authentication_failure" and success.event_type == "authentication_success"
                        and _utc(success.timestamp) - _utc(failed.timestamp) <= config.unusual_login_window):
                    score = scorer.score(60, 2, f"failed authentication followed by success for {username} from {source_ip}")
                    findings.append(DetectionFinding(self.rule_id, "unusual_login", "Unusual login sequence", score.reason,
                                                     score.value, score.severity, source_ip, username,
                                                     _utc(success.timestamp), [failed.id, success.id]))
                    break
        return findings


class PortScanRule(DetectionRule):
    rule_id = "port_scan_indicator"
    _port = re.compile(r"\bport\s+(\d{1,5})\b", re.IGNORECASE)

    def evaluate(self, events, config, scorer):
        groups: dict[str, list[SecurityEvent]] = defaultdict(list)
        for event in events:
            if event.source_ip and event.event_type == "network_connection":
                if self._port.search(event.description or event.raw_log or ""):
                    groups[event.source_ip].append(event)
        findings = []
        for source_ip, group in groups.items():
            for window in _windows(group, config.port_scan_window, config.port_scan_threshold):
                ports = {self._port.search(event.description or event.raw_log or "").group(1) for event in window}
                if len(ports) < config.port_scan_threshold:
                    continue
                score = scorer.score(70, len(ports), f"connections to {len(ports)} distinct ports from {source_ip}")
                findings.append(DetectionFinding(self.rule_id, "port_scan", "Potential port scan activity", score.reason,
                                                 score.value, score.severity, source_ip, None,
                                                 _utc(window[-1].timestamp), [event.id for event in window]))
                break
        return findings


DEFAULT_RULES = (BruteForceRule(), MultipleFailedLoginRule(), SuspiciousIPRule(), UnusualLoginRule(), PortScanRule())
