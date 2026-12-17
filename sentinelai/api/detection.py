"""HTTP endpoints for running deterministic detection rules."""

from flask import Blueprint, current_app, jsonify, request

from sentinelai.auth.decorators import admin_required
from sentinelai.detection.engine import DetectionEngine
from sentinelai.detection.config import DetectionConfig
from sentinelai.detection.statistical import StatisticalDetector, StatisticalModelError
from sentinelai.persistence.models import SecurityEvent
from sentinelai.security.artifacts import ArtifactSigner
from sentinelai.security.audit import audit_event

detection_bp = Blueprint("detection", __name__, url_prefix="/api/v1/detection")


def _detection_config() -> DetectionConfig:
    return DetectionConfig(
        statistical_minimum_baseline_events=current_app.config["STATISTICAL_MINIMUM_BASELINE_EVENTS"],
        statistical_contamination=current_app.config["STATISTICAL_CONTAMINATION"],
        statistical_anomaly_threshold=current_app.config["STATISTICAL_ANOMALY_THRESHOLD"],
        statistical_random_state=current_app.config["STATISTICAL_RANDOM_STATE"],
    )


def _signer() -> ArtifactSigner:
    return ArtifactSigner(
        current_app.config.get("MODEL_SIGNING_KEY"),
        current_app.config.get("MODEL_SIGNING_KEY_ID", "current"),
        current_app.config.get("MODEL_VERIFY_KEYS", {}),
    )


@detection_bp.post("/run")
@admin_required
def run_detection():
    """Run rules against stored events; request data cannot select SQL/files."""
    if request.data and not request.is_json:
        return jsonify({"error": "Request body must be JSON"}), 415
    if request.is_json and not isinstance(request.get_json(silent=True), dict):
        return jsonify({"error": "JSON body must be an object"}), 400
    try:
        detector = StatisticalDetector(current_app.config["STATISTICAL_MODEL_PATH"], signer=_signer())
        summary = DetectionEngine(config=_detection_config(), statistical_detector=detector).run()
    except StatisticalModelError as exc:
        return jsonify({"status": "failed", "error": str(exc)}), 503
    if summary.errors:
        audit_event("detection.run", "failure", errors=len(summary.errors))
        return jsonify({"status": "failed", "summary": summary.as_dict()}), 503
    audit_event("detection.run", "success", alerts_created=summary.alerts_created)
    return jsonify({"status": "completed", "summary": summary.as_dict()}), 200


@detection_bp.get("/status")
def detection_status():
    """Report that deterministic detection is available."""
    return jsonify({"status": "available", "engine": "rule-based"}), 200


@detection_bp.post("/statistical/train")
@admin_required
def train_statistical_detector():
    """Train the statistical detector from stored events only."""
    if request.data and not request.is_json:
        return jsonify({"error": "Request body must be JSON"}), 415
    if request.is_json and not isinstance(request.get_json(silent=True), dict):
        return jsonify({"error": "JSON body must be an object"}), 400
    try:
        detector = StatisticalDetector(current_app.config["STATISTICAL_MODEL_PATH"], signer=_signer())
        result = detector.train(
            SecurityEvent.query.order_by(SecurityEvent.timestamp, SecurityEvent.id).all(),
            _detection_config(),
        )
    except (OSError, StatisticalModelError, ValueError) as exc:
        return jsonify({"status": "failed", "error": str(exc)}), 503
    if result.status == "insufficient_data":
        return jsonify({"status": result.status, "summary": result.as_dict()}), 422
    return jsonify({"status": result.status, "summary": result.as_dict()}), 200
