"""Authentication services and Flask-Login integration."""

from flask_login import LoginManager
from flask_wtf.csrf import CSRFProtect

from sentinelai.persistence import db
from sentinelai.persistence.models import User

login_manager = LoginManager()
csrf_protect = CSRFProtect()
login_manager.login_view = "auth.login"
login_manager.login_message = "Sign in to access the SentinelAI console."
login_manager.session_protection = "strong"


@login_manager.user_loader
def load_user(user_id: str) -> User | None:
    """Load only active users into an authenticated session."""
    try:
        user = db.session.get(User, int(user_id))
    except (TypeError, ValueError):
        return None
    return user if user and user.is_active else None


def init_auth(app) -> None:
    """Initialize Flask-Login for the application."""
    login_manager.init_app(app)
    csrf_protect.init_app(app)


__all__ = ["init_auth", "login_manager"]
