"""Administrator-controlled export endpoints for optional integrations."""

from flask import Blueprint, current_app, jsonify, request

from sentinelai.auth.decorators import admin_required
from sentinelai.integrations.elasticsearch import ElasticsearchAdapter
from sentinelai.integrations.export_service import export_records, serialize_alert, serialize_event
from sentinelai.integrations.models import IntegrationError
from sentinelai.persistence import db
from sentinelai.persistence.models import Alert, SecurityEvent

integrations_bp = Blueprint("integrations", __name__, url_prefix="/api/v1/integrations")


def _adapter():
    provider = current_app.config.get("INTEGRATION_PROVIDER", "disabled")
    if provider == "disabled":
        return None
    if provider != "elasticsearch":
        raise ValueError("unsupported integration provider")
    if not current_app.config.get("ELASTICSEARCH_URL") or not current_app.config.get("ELASTICSEARCH_INDEX"):
        raise ValueError("Elasticsearch integration is not fully configured")
    return ElasticsearchAdapter(
        current_app.config["ELASTICSEARCH_URL"],
        current_app.config["ELASTICSEARCH_INDEX"],
        api_key=current_app.config.get("ELASTICSEARCH_API_KEY"),
        timeout=current_app.config["INTEGRATION_TIMEOUT"],
        batch_size=current_app.config["INTEGRATION_BATCH_SIZE"],
    )


@integrations_bp.get("/status")
@admin_required
def integration_status():
    """Return non-sensitive integration state without contacting a provider."""
    try:
        adapter = _adapter()
    except (ValueError, TypeError):
        return jsonify({"provider": current_app.config.get("INTEGRATION_PROVIDER", "disabled"), "configured": False}), 200
    if adapter is None:
        return jsonify({"provider": "disabled", "configured": False}), 200
    return jsonify(adapter.status()), 200


@integrations_bp.post("/export")
@admin_required
def export_integration_records():
    """Export selected local records to the configured provider."""
    if not request.is_json or not isinstance(request.get_json(silent=True), dict):
        return jsonify({"error": "JSON export object is required"}), 400
    payload = request.get_json()
    resource = payload.get("resource", "alerts")
    record_ids = payload.get("ids")
    if resource not in {"alerts", "events"}:
        return jsonify({"error": "resource must be alerts or events"}), 400
    if not isinstance(record_ids, list) or not record_ids or len(record_ids) > 100:
        return jsonify({"error": "ids must contain between 1 and 100 records"}), 400
    if any(isinstance(record_id, bool) or not isinstance(record_id, int) or record_id < 1 for record_id in record_ids):
        return jsonify({"error": "ids must contain positive integers"}), 400
    if len(record_ids) != len(set(record_ids)):
        return jsonify({"error": "ids must be unique"}), 400
    try:
        adapter = _adapter()
    except (ValueError, TypeError) as exc:
        return jsonify({"error": str(exc)}), 503
    if adapter is None:
        return jsonify({"error": "integrations are disabled"}), 503
    model = Alert if resource == "alerts" else SecurityEvent
    records = db.session.query(model).filter(model.id.in_(record_ids)).all()
    if len(records) != len(set(record_ids)):
        return jsonify({"error": "one or more records were not found"}), 404
    serialized = [serialize_alert(record) if resource == "alerts" else serialize_event(record) for record in records]
    try:
        summary = export_records(adapter, serialized)
    except IntegrationError:
        return jsonify({"error": "external export failed; local records were unchanged"}), 502
    return jsonify({"status": "completed", "summary": summary.as_dict()}), 200
