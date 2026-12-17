"""Read-only, paginated alert endpoints."""

from flask import Blueprint, jsonify, request

from sentinelai.auth.decorators import required_login
from sentinelai.persistence import db
from sentinelai.persistence.models import Alert

alerts_bp = Blueprint("alerts", __name__, url_prefix="/api/v1/alerts")


def _serialize(alert: Alert) -> dict[str, object]:
    return {
        "id": alert.id,
        "title": alert.title,
        "description": alert.description,
        "severity": alert.severity,
        "source_ip": alert.source_ip,
        "username": alert.username,
        "status": alert.status,
        "detection_type": alert.detection_type,
        "rule_id": alert.rule_id,
        "risk_score": alert.risk_score,
        "detected_at": alert.detected_at,
        "related_event_ids": alert.related_event_ids or [],
        "created_at": alert.created_at,
        "updated_at": alert.updated_at,
    }


@alerts_bp.get("")
@required_login
def list_alerts():
    """Return alerts with bounded page/per_page query parameters."""
    try:
        page = int(request.args.get("page", "1"))
        per_page = int(request.args.get("per_page", "20"))
    except ValueError:
        return jsonify({"error": "page and per_page must be integers"}), 400
    if page < 1 or per_page < 1 or per_page > 100:
        return jsonify({"error": "page must be positive and per_page must be 1-100"}), 400
    query = Alert.query.order_by(Alert.created_at.desc(), Alert.id.desc())
    pagination = query.paginate(page=page, per_page=per_page, error_out=False)
    return jsonify({
        "items": [_serialize(alert) for alert in pagination.items],
        "page": page,
        "per_page": per_page,
        "total": pagination.total,
        "pages": pagination.pages,
    }), 200


@alerts_bp.get("/<int:alert_id>")
@required_login
def get_alert(alert_id: int):
    """Return one alert without exposing ORM or database internals."""
    alert = db.session.get(Alert, alert_id)
    if alert is None:
        return jsonify({"error": "Alert not found"}), 404
    return jsonify(_serialize(alert)), 200
