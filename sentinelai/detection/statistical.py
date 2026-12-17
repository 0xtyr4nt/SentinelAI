"""Validated, explainable statistical anomaly detection over stored events."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Iterable

from sklearn.ensemble import IsolationForest
from sklearn.feature_extraction import DictVectorizer

from sentinelai.detection.config import DetectionConfig
from sentinelai.detection.rules import DetectionFinding
from sentinelai.persistence.models import SecurityEvent
from sentinelai.security.artifacts import ArtifactSecurityError, ArtifactSigner, load_signed_joblib, signed_artifact_path, write_signed_joblib


MODEL_VERSION = 1
MODEL_FILENAME = "statistical_detector.joblib"


@dataclass
class StatisticalResult:
    """A safe outcome from training or statistical detection."""

    status: str
    reason: str | None = None
    baseline_size: int = 0
    findings: list[DetectionFinding] = field(default_factory=list)

    def as_dict(self) -> dict[str, object]:
        return {
            "status": self.status,
            "reason": self.reason,
            "baseline_size": self.baseline_size,
            "findings": len(self.findings),
        }


class StatisticalModelError(Exception):
    """Raised when a configured statistical artifact is unsafe or invalid."""


class StatisticalDetector:
    """Train and load a bounded IsolationForest model for event anomalies."""

    def __init__(self, model_path: str | Path, model_directory: str | Path | None = None,
                 signer: ArtifactSigner | None = None) -> None:
        self.model_path = Path(model_path)
        self.model_directory = Path(model_directory) if model_directory else self.model_path.parent
        self.signer = signer
        self._validate_location()

    def _validate_location(self) -> None:
        root = self.model_directory.resolve()
        path = self.model_path.resolve(strict=False)
        checksum = self.checksum_path.resolve(strict=False)
        if (
            path.parent != root
            or checksum.parent != root
            or path.name != MODEL_FILENAME
            or self.model_path.is_symlink()
            or self.checksum_path.is_symlink()
        ):
            raise StatisticalModelError("statistical model path is outside the approved artifact location")

    @property
    def checksum_path(self) -> Path:
        return self.model_path.with_suffix(".sha256")

    @property
    def signature_path(self) -> Path:
        return signed_artifact_path(self.model_path)

    @staticmethod
    def _valid_events(events: Iterable[SecurityEvent]) -> list[SecurityEvent]:
        valid = []
        for event in events:
            if (
                not isinstance(getattr(event, "id", None), int)
                or not isinstance(getattr(event, "event_type", None), str)
                or not event.event_type.strip()
                or not isinstance(getattr(event, "timestamp", None), datetime)
                or getattr(event, "severity", None) not in {"low", "medium", "high", "critical"}
            ):
                continue
            valid.append(event)
        return valid

    @staticmethod
    def _features(events: list[SecurityEvent]) -> list[dict[str, object]]:
        source_counts: dict[str, int] = {}
        for event in events:
            if isinstance(event.source_ip, str) and event.source_ip:
                source_counts[event.source_ip] = source_counts.get(event.source_ip, 0) + 1
        rows = []
        for event in events:
            description = event.description if isinstance(event.description, str) else ""
            event_type = event.event_type.strip().lower()
            rows.append({
                "event_type": event_type,
                "severity": event.severity,
                "has_source_ip": isinstance(event.source_ip, str) and bool(event.source_ip),
                "has_destination_ip": isinstance(event.destination_ip, str) and bool(event.destination_ip),
                "has_username": isinstance(event.username, str) and bool(event.username),
                "source_event_count": source_counts.get(event.source_ip, 0) if isinstance(event.source_ip, str) else 0,
                "description_length": min(len(description), 1000),
                "is_authentication_failure": event_type == "authentication_failure",
                "is_network_event": event_type == "network_connection",
            })
        return rows

    def _write_artifact(self, artifact: dict[str, object]) -> None:
        if self.signer is None:
            raise StatisticalModelError("model signing is not configured")
        write_signed_joblib(
            artifact,
            self.model_path,
            self.signer,
            self.model_directory,
            expected_filename=MODEL_FILENAME,
        )
        digest = hashlib.sha256(self.model_path.read_bytes()).hexdigest()
        self.checksum_path.write_text(digest, encoding="ascii")

    def train(self, events: Iterable[SecurityEvent], config: DetectionConfig) -> StatisticalResult:
        valid = self._valid_events(events)
        if len(valid) < config.statistical_minimum_baseline_events:
            return StatisticalResult(
                status="insufficient_data",
                reason=(f"at least {config.statistical_minimum_baseline_events} valid baseline events are required"),
                baseline_size=len(valid),
            )
        vectorizer = DictVectorizer(sparse=False)
        matrix = vectorizer.fit_transform(self._features(valid))
        model = IsolationForest(
            contamination=config.statistical_contamination,
            random_state=config.statistical_random_state,
            n_estimators=100,
        )
        model.fit(matrix)
        self._write_artifact({
            "version": MODEL_VERSION,
            "model": model,
            "vectorizer": vectorizer,
            "minimum_baseline_events": config.statistical_minimum_baseline_events,
            "contamination": config.statistical_contamination,
            "anomaly_threshold": config.statistical_anomaly_threshold,
        })
        return StatisticalResult(status="trained", baseline_size=len(valid))

    def _load_artifact(self) -> dict[str, object]:
        self._validate_location()
        if self.signer is None:
            raise StatisticalModelError("model signing is not configured")
        if not self.model_path.is_file() or not self.checksum_path.is_file() or not self.signature_path.is_file():
            raise StatisticalModelError("statistical model artifact is unavailable")
        digest = hashlib.sha256(self.model_path.read_bytes()).hexdigest()
        expected = self.checksum_path.read_text(encoding="ascii").strip()
        if digest != expected:
            raise StatisticalModelError("statistical model checksum validation failed")
        try:
            artifact = load_signed_joblib(
                self.model_path,
                self.signer,
                self.model_directory,
                expected_filename=MODEL_FILENAME,
            )
        except ArtifactSecurityError as exc:
            raise StatisticalModelError(str(exc)) from exc
        if not isinstance(artifact, dict) or artifact.get("version") != MODEL_VERSION:
            raise StatisticalModelError("statistical model artifact is invalid")
        if not isinstance(artifact.get("model"), IsolationForest) or not isinstance(artifact.get("vectorizer"), DictVectorizer):
            raise StatisticalModelError("statistical model components are invalid")
        return artifact

    def detect(self, events: Iterable[SecurityEvent], config: DetectionConfig) -> StatisticalResult:
        valid = self._valid_events(events)
        if len(valid) < config.statistical_minimum_baseline_events:
            return StatisticalResult(
                status="insufficient_data",
                reason=(f"at least {config.statistical_minimum_baseline_events} valid events are required"),
                baseline_size=len(valid),
            )
        try:
            artifact = self._load_artifact()
        except (OSError, StatisticalModelError, ValueError, TypeError) as exc:
            return StatisticalResult(status="unavailable", reason=str(exc), baseline_size=len(valid))
        vectorizer = artifact["vectorizer"]
        model = artifact["model"]
        matrix = vectorizer.transform(self._features(valid))
        decisions = model.decision_function(matrix)
        findings = []
        for event, decision in zip(valid, decisions):
            if decision > config.statistical_anomaly_threshold:
                continue
            score = min(100, 60 + round(abs(float(decision)) * 100))
            severity = "critical" if score >= 75 else "high"
            explanation = (
                f"IsolationForest decision score {float(decision):.4f} is at or below "
                f"the configured anomaly threshold {config.statistical_anomaly_threshold:.4f}; "
                "the event's structured activity differs from the trained baseline."
            )
            findings.append(DetectionFinding(
                "statistical_isolation_forest",
                "statistical_anomaly",
                "Statistical activity anomaly",
                explanation,
                score,
                severity,
                event.source_ip,
                event.username,
                event.timestamp,
                [event.id],
            ))
        return StatisticalResult(status="completed", baseline_size=len(valid), findings=findings)
