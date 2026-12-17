"""Validation for production security configuration."""

import hmac

from sentinelai.security.artifacts import MIN_SIGNING_KEY_LENGTH


def validate_production_secrets(secret_key: object, model_signing_key: object) -> None:
    """Reject missing, weak, placeholder, or reused production secrets."""
    placeholder_markers = ("replace-with", "testing-only", "changeme", "development")
    for label, value in (("SECRET_KEY", secret_key), ("model signing key", model_signing_key)):
        if not isinstance(value, str) or len(value) < MIN_SIGNING_KEY_LENGTH:
            raise RuntimeError(f"{label} must be configured with at least 32 characters")
        if any(marker in value.lower() for marker in placeholder_markers):
            raise RuntimeError(f"{label} cannot use a placeholder or development value")
    if hmac.compare_digest(secret_key, model_signing_key):
        raise RuntimeError("SECRET_KEY and model signing key must be different")
