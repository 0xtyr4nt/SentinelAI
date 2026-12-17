"""Model loading and prediction service with explicit failure handling."""

from pathlib import Path
from typing import Any

import joblib

from sentinelai.ml.features import FeatureExtractor


class ModelNotFoundError(FileNotFoundError):
    """Raised when a model has not been trained or the artifact is missing."""


class InvalidEventError(ValueError):
    """Raised when a prediction request is not a usable normalized event."""


class PredictionService:
    """Load a saved pipeline and classify normalized events."""

    def __init__(self, model_path: str | Path) -> None:
        self.model_path = Path(model_path)
        self.extractor = FeatureExtractor()

    def load(self) -> dict[str, Any]:
        if not self.model_path.is_file():
            raise ModelNotFoundError(f"Model artifact not found: {self.model_path.name}")
        try:
            return joblib.load(self.model_path)
        except Exception as exc:
            raise ValueError("Model artifact could not be loaded") from exc

    def predict(self, event: Any) -> dict[str, Any]:
        if not isinstance(event, dict) and not hasattr(event, "event_type"):
            raise InvalidEventError("Event must be a JSON object or normalized event")
        if not _get(event, "event_type") and not _get(event, "description"):
            raise InvalidEventError("Event requires event_type or description")
        bundle = self.load()
        frame = self.extractor.to_frame([event])
        pipeline = bundle["pipeline"]
        category = str(pipeline.predict(frame)[0])
        result: dict[str, Any] = {"category": category, "model_file": self.model_path.name}
        if hasattr(pipeline, "predict_proba"):
            probabilities = pipeline.predict_proba(frame)[0]
            result["confidence"] = float(max(probabilities))
            result["confidence_note"] = "Uncalibrated classifier confidence; not a guaranteed probability."
        return result

    def status(self) -> dict[str, Any]:
        return {"available": self.model_path.is_file(), "model_file": self.model_path.name}


def _get(event: Any, name: str) -> Any:
    return event.get(name) if isinstance(event, dict) else getattr(event, name, None)
