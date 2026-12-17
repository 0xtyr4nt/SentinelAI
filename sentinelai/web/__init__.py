"""Flask application factory."""

import os
from pathlib import Path

import click
from flask import Flask
from sqlalchemy import inspect, text

from sentinelai.api import register_api
from sentinelai.auth import init_auth
from sentinelai.auth.routes import auth_bp
from sentinelai.persistence import db
from sentinelai.persistence import models  # noqa: F401  # register tables
from sentinelai.persistence.models import User
from sentinelai.web.config import Config
from sentinelai.web.alerts import web_alerts_bp


def create_app(testing: bool = False, config_overrides: dict | None = None) -> Flask:
    """Create a configured Flask application.

    Args:
        testing: Enable Flask testing mode for the pytest client.
            Production-style defaults stay in place when this is false.

    Returns:
        A Flask application with the versioned JSON API registered.
    """
    app = Flask(__name__, instance_relative_config=True)
    app.config.from_object(Config)
    app.config["TESTING"] = testing
    if not config_overrides or "WTF_CSRF_ENABLED" not in config_overrides:
        app.config["WTF_CSRF_ENABLED"] = not testing
    if not config_overrides or "SECRET_KEY" not in config_overrides:
        app.config["SECRET_KEY"] = os.environ.get("SENTINELAI_SECRET_KEY") or (
            "testing-only-secret" if testing else None
        )
    Path(app.instance_path).mkdir(parents=True, exist_ok=True)
    default_database = Path(app.instance_path) / "sentinelai.db"
    app.config["SQLALCHEMY_DATABASE_URI"] = os.environ.get(
        "SENTINELAI_DATABASE_URL", f"sqlite:///{default_database.as_posix()}"
    )
    if config_overrides:
        app.config.update(config_overrides)
    app.config.setdefault("ML_MODEL_PATH", str(Path(app.instance_path) / "models" / "threat_classifier.joblib"))
    app.config.setdefault("STATISTICAL_MODEL_PATH", str(Path(app.instance_path) / "models" / "statistical_detector.joblib"))
    app.config.setdefault("ML_ADMIN_TOKEN", os.environ.get("SENTINELAI_ML_ADMIN_TOKEN"))
    if not config_overrides or "INTEGRATION_PROVIDER" not in config_overrides:
        app.config["INTEGRATION_PROVIDER"] = os.environ.get("SENTINELAI_INTEGRATION_PROVIDER", "disabled")
    if not config_overrides or "ELASTICSEARCH_URL" not in config_overrides:
        app.config["ELASTICSEARCH_URL"] = os.environ.get("SENTINELAI_ELASTICSEARCH_URL")
    if not config_overrides or "ELASTICSEARCH_INDEX" not in config_overrides:
        app.config["ELASTICSEARCH_INDEX"] = os.environ.get("SENTINELAI_ELASTICSEARCH_INDEX")
    if not config_overrides or "ELASTICSEARCH_API_KEY" not in config_overrides:
        app.config["ELASTICSEARCH_API_KEY"] = os.environ.get("SENTINELAI_ELASTICSEARCH_API_KEY")
    db.init_app(app)
    init_auth(app)

    @app.cli.command("init-db")
    def init_db_command() -> None:
        """Explicitly create local database tables; never run at startup."""
        db.create_all()
        alert_columns = {
            "rule_id": "VARCHAR(100)",
            "risk_score": "INTEGER",
            "username": "VARCHAR(255)",
            "detected_at": "DATETIME",
            "related_event_ids": "JSON",
            "dedup_key": "VARCHAR(255)",
        }
        existing = {column["name"] for column in inspect(db.engine).get_columns("alerts")}
        for name, definition in alert_columns.items():
            if name not in existing:
                db.session.execute(text(f"ALTER TABLE alerts ADD COLUMN {name} {definition}"))
        db.session.commit()
        print("Initialized SentinelAI database tables.")

    @app.cli.command("create-admin")
    @click.option("--username", prompt=True, help="Administrator username")
    def create_admin_command(username: str) -> None:
        """Create the first administrator without accepting a password argument."""
        username = username.strip()
        if not username:
            raise click.UsageError("Username cannot be empty")
        if User.query.filter_by(username=username).first() is not None:
            raise click.ClickException("That username already exists")
        password = click.prompt("Administrator password", hide_input=True, confirmation_prompt=True)
        if len(password) < 12:
            raise click.ClickException("Password must be at least 12 characters")
        user = User(username=username, role="admin")
        user.set_password(password)
        db.session.add(user)
        db.session.commit()
        click.echo(f"Created administrator account: {username}")
    # Flask 3.1 sorts JSON keys by default. Keep the documented field order.
    app.json.sort_keys = False
    register_api(app)
    app.register_blueprint(web_alerts_bp)
    app.register_blueprint(auth_bp)
    return app
