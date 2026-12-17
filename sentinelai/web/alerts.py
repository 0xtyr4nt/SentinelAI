"""Read-only server-rendered analyst views for security alerts."""

from flask import Blueprint, render_template, request

from sentinelai.auth.decorators import required_login
from sentinelai.services.alert_queries import AlertQueryService

web_alerts_bp = Blueprint("web_alerts", __name__)


def _positive_int(value: str | None, default: int) -> int:
    try:
        parsed = int(value or default)
    except ValueError as exc:
        raise ValueError("pagination values must be integers") from exc
    return parsed


@web_alerts_bp.get("/alerts")
@required_login
def alert_list():
    """Render the paginated analyst alert queue."""
    try:
        page = _positive_int(request.args.get("page"), 1)
        per_page = _positive_int(request.args.get("per_page"), 20)
        alert_page = AlertQueryService().list_alerts(page, per_page)
    except ValueError as exc:
        return render_template("alerts/error.html", message=str(exc)), 400
    return render_template("alerts/list.html", alert_page=alert_page)


@web_alerts_bp.get("/alerts/<int:alert_id>")
@required_login
def alert_detail(alert_id: int):
    """Render one alert, omitting raw log content from the analyst page."""
    alert = AlertQueryService().get_alert(alert_id)
    if alert is None:
        return render_template("alerts/error.html", message="Alert not found"), 404
    return render_template("alerts/detail.html", alert=alert)
