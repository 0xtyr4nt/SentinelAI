"""Reproducible local model training and evaluation."""

from dataclasses import dataclass
from pathlib import Path
from typing import Any

from sklearn.compose import ColumnTransformer
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.impute import SimpleImputer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import accuracy_score, classification_report, confusion_matrix
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import OneHotEncoder

from sentinelai.ml.dataset import FEATURE_COLUMNS, LABEL_COLUMN, LABELS, load_training_dataset
from sentinelai.security.artifacts import ArtifactSigner, write_signed_joblib

RANDOM_STATE = 42
MODEL_FILENAME = "threat_classifier.joblib"


@dataclass(frozen=True)
class TrainingResult:
    model_path: str
    metrics: dict[str, Any]
    train_size: int
    test_size: int
    labels: list[str]


def split_dataset(frame, test_size: float = 0.25, random_state: int = RANDOM_STATE):
    """Return stratified train/test frames and preserve disjoint event IDs."""
    train, test = train_test_split(frame, test_size=test_size, random_state=random_state, stratify=frame[LABEL_COLUMN])
    if set(train["event_id"]) & set(test["event_id"]):
        raise ValueError("Training and testing records overlap")
    return train, test


def build_pipeline() -> Pipeline:
    preprocess = ColumnTransformer(
        transformers=[
            ("description", TfidfVectorizer(ngram_range=(1, 2)), "description"),
            ("categorical", Pipeline([
                ("impute", SimpleImputer(strategy="most_frequent")),
                ("encode", OneHotEncoder(handle_unknown="ignore")),
            ]), ["event_type", "severity", "auth_outcome"]),
            ("numeric", SimpleImputer(strategy="median"), ["username_present", "source_ip_private", "failed_login_count", "event_frequency"]),
        ],
        remainder="drop",
    )
    return Pipeline([
        ("preprocess", preprocess),
        ("classifier", LogisticRegression(max_iter=1000, class_weight="balanced", random_state=RANDOM_STATE)),
    ])


class ModelTrainer:
    """Train and persist the local classifier on the fixed labeled dataset."""

    def __init__(self, model_path: str | Path, signer: ArtifactSigner | None = None) -> None:
        self.model_path = Path(model_path)
        self.signer = signer

    def train(self, dataset_path: str | Path | None = None) -> TrainingResult:
        frame = load_training_dataset(dataset_path)
        train, test = split_dataset(frame)
        pipeline = build_pipeline()
        pipeline.fit(train[list(FEATURE_COLUMNS)], train[LABEL_COLUMN])
        predictions = pipeline.predict(test[list(FEATURE_COLUMNS)])
        labels = sorted(LABELS)
        metrics = {
            "accuracy": float(accuracy_score(test[LABEL_COLUMN], predictions)),
            "classification_report": classification_report(test[LABEL_COLUMN], predictions, labels=labels, output_dict=True, zero_division=0),
            "confusion_matrix": confusion_matrix(test[LABEL_COLUMN], predictions, labels=labels).tolist(),
            "labels": labels,
            "random_state": RANDOM_STATE,
            "synthetic_data": True,
        }
        if self.signer is None:
            raise ValueError("model signing is not configured")
        write_signed_joblib(
            {"pipeline": pipeline, "metrics": metrics, "labels": labels, "feature_columns": list(FEATURE_COLUMNS)},
            self.model_path,
            self.signer,
            expected_filename=MODEL_FILENAME,
        )
        return TrainingResult(str(self.model_path), metrics, len(train), len(test), labels)
