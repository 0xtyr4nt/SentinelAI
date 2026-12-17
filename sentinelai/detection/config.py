"""Configurable thresholds for deterministic detection rules."""

from dataclasses import dataclass
from datetime import timedelta


@dataclass(frozen=True)
class DetectionConfig:
    """Rule thresholds; these are heuristics, not probabilities."""

    brute_force_threshold: int = 5
    brute_force_window: timedelta = timedelta(minutes=5)
    multiple_failed_threshold: int = 3
    multiple_failed_window: timedelta = timedelta(minutes=5)
    suspicious_ip_threshold: int = 3
    suspicious_ip_window: timedelta = timedelta(minutes=10)
    unusual_login_window: timedelta = timedelta(minutes=5)
    port_scan_threshold: int = 5
    port_scan_window: timedelta = timedelta(minutes=5)
    statistical_minimum_baseline_events: int = 10
    statistical_contamination: float = 0.1
    statistical_anomaly_threshold: float = -0.1
    statistical_random_state: int = 42

    def __post_init__(self) -> None:
        for name in (
            "brute_force_threshold",
            "multiple_failed_threshold",
            "suspicious_ip_threshold",
            "port_scan_threshold",
        ):
            if getattr(self, name) < 1:
                raise ValueError(f"{name} must be greater than zero")
        if self.statistical_minimum_baseline_events < 2:
            raise ValueError("statistical_minimum_baseline_events must be at least two")
        if not 0 < self.statistical_contamination <= 0.5:
            raise ValueError("statistical_contamination must be greater than zero and at most 0.5")
