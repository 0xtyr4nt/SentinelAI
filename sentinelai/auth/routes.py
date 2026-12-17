"""Browser authentication routes."""

from datetime import datetime, timedelta, timezone
from urllib.parse import urljoin, urlparse

from flask import Blueprint, current_app, flash, redirect, render_template, request, session, url_for
from flask_login import current_user, login_user, logout_user
from flask_wtf import FlaskForm
from wtforms import PasswordField, StringField, SubmitField
from wtforms.validators import DataRequired

from sentinelai.persistence import db
from sentinelai.persistence.models import User
from sentinelai.security.rate_limit import distinct_account_ips, is_ip_throttled, login_keys, record_attempt
from sentinelai.security.audit import audit_event

auth_bp = Blueprint("auth", __name__)


class LoginForm(FlaskForm):
    username = StringField("Username", validators=[DataRequired()])
    password = PasswordField("Password", validators=[DataRequired()])
    submit = SubmitField("Sign in")


def _safe_next_url(target: str | None) -> str:
    if not target:
        return url_for("web_alerts.alert_list")
    host_url = urlparse(request.host_url)
    redirect_url = urlparse(urljoin(request.host_url, target))
    if redirect_url.scheme in {"http", "https"} and redirect_url.netloc == host_url.netloc:
        return redirect_url.path + (f"?{redirect_url.query}" if redirect_url.query else "")
    return url_for("web_alerts.alert_list")


@auth_bp.route("/login", methods=["GET", "POST"])
def login():
    """Authenticate a local analyst without exposing credential details."""
    if current_user.is_authenticated:
        return redirect(url_for("web_alerts.alert_list"))
    form = LoginForm()
    if form.validate_on_submit():
        username_digest, ip_digest = login_keys(form.username.data)
        if is_ip_throttled(ip_digest):
            audit_event("auth.login", "throttled")
            flash("Invalid username or password.", "error")
            return render_template("auth/login.html", form=form), 401
        user = User.query.filter_by(username=form.username.data.strip()).first()
        now = datetime.now(timezone.utc)
        locked_until = user.locked_until if user else None
        if locked_until and locked_until.tzinfo is None:
            locked_until = locked_until.replace(tzinfo=timezone.utc)
        locked = bool(locked_until and locked_until > now)
        try:
            valid = user and user.is_active and not locked and user.check_password(form.password.data)
        except (TypeError, ValueError):
            valid = False
        if not valid:
            if user and user.is_active and not locked:
                user.failed_login_count += 1
                threshold = current_app.config["AUTH_LOGIN_FAILURE_LIMIT"]
                record_attempt(username_digest, ip_digest, False)
                if user.failed_login_count >= threshold and distinct_account_ips(username_digest) >= 2:
                    user.locked_until = now + timedelta(seconds=current_app.config["AUTH_LOCKOUT_SECONDS"])
                db.session.commit()
            elif not user:
                record_attempt(username_digest, ip_digest, False)
                db.session.commit()
            flash("Invalid username or password.", "error")
            audit_event("auth.login", "failure", user_id=user.id if user else None)
            return render_template("auth/login.html", form=form), 401
        user.failed_login_count = 0
        user.locked_until = None
        user.last_login_at = now
        record_attempt(username_digest, ip_digest, True)
        db.session.commit()
        session.permanent = True
        login_user(user, remember=False, fresh=True)
        audit_event("auth.login", "success", user_id=user.id, role=user.role)
        return redirect(_safe_next_url(request.args.get("next")))
    return render_template("auth/login.html", form=form)


@auth_bp.post("/logout")
def logout():
    """Clear the current session."""
    logout_user()
    audit_event("auth.logout", "success")
    return redirect(url_for("auth.login"))


__all__ = ["auth_bp"]
