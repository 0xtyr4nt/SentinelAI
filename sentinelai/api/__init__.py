"""JSON HTTP interface.

Route modules stay here. The web package creates the Flask application and
calls register_api(); this package does not import the application factory.
"""

from flask import Flask

from sentinelai.api.health import health_bp
from sentinelai.api.ingestion import ingestion_bp
from sentinelai.api.alerts import alerts_bp
from sentinelai.api.detection import detection_bp
from sentinelai.api.ml import ml_bp
from sentinelai.api.integrations import integrations_bp


def register_api(app: Flask) -> None:
    """Attach the versioned API blueprints to an existing application."""
    app.register_blueprint(health_bp)
    app.register_blueprint(ingestion_bp)
    app.register_blueprint(detection_bp)
    app.register_blueprint(alerts_bp)
    app.register_blueprint(ml_bp)
    app.register_blueprint(integrations_bp)
