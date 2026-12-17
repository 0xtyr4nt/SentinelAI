"""Controlled HTTP endpoints for local ML training and prediction."""

import hmac

from flask import Blueprint, current_app, jsonify, request

from sentinelai.ml.prediction import InvalidEventError, ModelNotFoundError, PredictionService
from sentinelai.ml.training import ModelTrainer
from sentinelai.auth.decorators import admin_required, required_login
from sentinelai.security.artifacts import ArtifactSigner
from sentinelai.security.audit import audit_event

ml_bp = Blueprint("ml", __name__, url_prefix="/api/v1/ml")


def _service() -> PredictionService:
    return PredictionService(current_app.config["ML_MODEL_PATH"], _signer())


def _signer() -> ArtifactSigner:
    return ArtifactSigner(
        current_app.config.get("MODEL_SIGNING_KEY"),
        current_app.config.get("MODEL_SIGNING_KEY_ID", "current"),
        current_app.config.get("MODEL_VERIFY_KEYS", {}),
    )


@ml_bp.get("/status")
def ml_status():
    """Return local model availability without exposing filesystem paths."""
    return jsonify(_service().status()), 200


@ml_bp.post("/predict")
@required_login
def ml_predict():
    """Classify one normalized event with the saved local pipeline."""
    if not request.is_json or not isinstance(request.get_json(silent=True), dict):
        return jsonify({"error": "JSON event object is required"}), 400
    try:
        return jsonify(_service().predict(request.get_json())), 200
    except ModelNotFoundError:
        return jsonify({"error": "ML model is not trained"}), 503
    except InvalidEventError as exc:
        return jsonify({"error": str(exc)}), 400
    except ValueError:
        return jsonify({"error": "ML model is invalid"}), 503


@ml_bp.post("/train")
@admin_required
def ml_train():
    """Train only through an explicit development/admin token."""
    expected = current_app.config.get("ML_ADMIN_TOKEN")
    supplied = request.headers.get("X-SentinelAI-ML-Token", "")
    if not expected or not hmac.compare_digest(supplied, expected):
        return jsonify({"error": "ML training authorization required"}), 403
    if request.data and (not request.is_json or not isinstance(request.get_json(silent=True), dict)):
        return jsonify({"error": "Request body must be a JSON object"}), 400
    try:
        result = ModelTrainer(current_app.config["ML_MODEL_PATH"], _signer()).train()
        audit_event("ml.training", "success")
        return jsonify({
            "status": "completed",
            "model_file": result.model_path.split("\\")[-1].split("/")[-1],
            "train_size": result.train_size,
            "test_size": result.test_size,
            "labels": result.labels,
            "metrics": result.metrics,
        }), 200
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    except OSError:
        return jsonify({"error": "ML model could not be saved"}), 503
