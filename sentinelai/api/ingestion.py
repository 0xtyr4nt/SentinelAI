"""Safe API endpoints for ingesting repository-provided simulated logs."""

from pathlib import Path

from flask import Blueprint, current_app, jsonify, request

from sentinelai.auth.decorators import admin_required
from sentinelai.ingestion.collectors import SampleLogCollector
from sentinelai.ingestion.service import IngestionService

ingestion_bp = Blueprint("ingestion", __name__, url_prefix="/api/v1/ingestion")


def _sample_path() -> Path:
    return Path(current_app.config.get("SAMPLE_LOG_PATH", Path(__file__).parents[1] / "ingestion" / "samples" / "security.log"))


@ingestion_bp.post("/sample")
@admin_required
def ingest_sample():
    """Ingest the fixed simulated sample file; no client path is accepted."""
    if request.data and not request.is_json:
        return jsonify({"error": "Request body must be JSON"}), 415
    if request.is_json and not isinstance(request.get_json(silent=True), dict):
        return jsonify({"error": "JSON body must be an object"}), 400
    result = SampleLogCollector(_sample_path()).collect()
    summary = IngestionService().ingest(result.entries)
    summary.errors.extend(result.errors)
    if any(reason.startswith("database insertion failed") for reason in summary.skipped_reasons):
        return jsonify({"status": "failed", "summary": summary.as_dict()}), 503
    return jsonify({"status": "completed", "summary": summary.as_dict()}), 201


@ingestion_bp.get("/status")
def ingestion_status():
    """Report the availability of the fixed sample source."""
    return jsonify({"status": "available", "sample_source": "simulated"}), 200
