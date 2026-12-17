"""Health route for the versioned JSON API.

The response reports that this process can serve HTTP. It does not check
a database, a model, or an external platform, and it does not require
authentication.
"""

from flask import Blueprint, current_app, jsonify

health_bp = Blueprint("health", __name__, url_prefix="/api/v1")


@health_bp.get("/health")
def health():
    """Return process liveness for GET /api/v1/health."""
    body = {
        "status": "healthy",
        "application": current_app.config["APPLICATION_NAME"],
        "version": current_app.config["APPLICATION_VERSION"],
    }
    return jsonify(body), 200
