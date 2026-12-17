"""Validation and loading for the isolated simulated training dataset."""

from pathlib import Path

import pandas as pd

DATASET_PATH = Path(__file__).with_name("data") / "training_events.csv"
FEATURE_COLUMNS = (
    "event_type",
    "description",
    "severity",
    "username_present",
    "source_ip_private",
    "failed_login_count",
    "event_frequency",
    "auth_outcome",
)
LABEL_COLUMN = "label"
REQUIRED_COLUMNS = ("event_id", *FEATURE_COLUMNS, LABEL_COLUMN)
LABELS = frozenset({
    "normal_activity",
    "brute_force_activity",
    "suspicious_authentication",
    "port_scanning_indicator",
    "suspicious_network_activity",
})


def load_training_dataset(path: str | Path | None = None) -> pd.DataFrame:
    """Load and validate only the fixed local labeled dataset."""
    dataset_path = Path(path) if path else DATASET_PATH
    frame = pd.read_csv(dataset_path)
    validate_training_dataset(frame)
    return frame


def validate_training_dataset(frame: pd.DataFrame) -> None:
    """Reject missing schema, labels, or duplicate records before splitting."""
    missing = [column for column in REQUIRED_COLUMNS if column not in frame.columns]
    if missing:
        raise ValueError(f"Training dataset missing columns: {', '.join(missing)}")
    if frame.empty:
        raise ValueError("Training dataset is empty")
    if frame["event_id"].isna().any() or frame["event_id"].duplicated().any():
        raise ValueError("Training dataset contains duplicate or missing event_id values")
    if frame[LABEL_COLUMN].isna().any() or not set(frame[LABEL_COLUMN]).issubset(LABELS):
        raise ValueError("Training dataset contains missing or unsupported labels")
    fingerprint = frame[list(FEATURE_COLUMNS) + [LABEL_COLUMN]].fillna("").astype(str).agg("|".join, axis=1)
    if fingerprint.duplicated().any():
        raise ValueError("Training dataset contains duplicate feature records")
    if frame[LABEL_COLUMN].nunique() < 2:
        raise ValueError("Training dataset must contain at least two labels")
