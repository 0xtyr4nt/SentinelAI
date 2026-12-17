"""Authorization decorators for role-protected routes."""

from functools import wraps

from flask import jsonify, redirect, request, url_for
from flask_login import current_user


def _unauthorized_response():
    if request.path.startswith("/api/"):
        return jsonify({"error": "Authentication required"}), 401
    return None


def required_login(view):
    """Require a session and return JSON errors for API callers."""
    @wraps(view)
    def wrapped(*args, **kwargs):
        if not current_user.is_authenticated:
            response = _unauthorized_response()
            if response:
                return response
            return redirect(url_for("auth.login", next=request.full_path))
        return view(*args, **kwargs)

    return wrapped


def admin_required(view):
    """Require an authenticated administrator."""
    @wraps(view)
    @required_login
    def wrapped(*args, **kwargs):
        if current_user.role != "admin":
            if request.path.startswith("/api/"):
                return jsonify({"error": "Administrator access required"}), 403
            return "Administrator access required", 403
        return view(*args, **kwargs)

    return wrapped


__all__ = ["admin_required", "required_login"]
