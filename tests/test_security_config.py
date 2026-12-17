"""Production security configuration tests."""

import pytest

from sentinelai.security.config import validate_production_secrets


STRONG_SECRET = "application-secret-012345678901234567890123"
STRONG_MODEL_KEY = "model-signing-key-012345678901234567890123"


def test_production_secrets_require_strong_distinct_values():
    validate_production_secrets(STRONG_SECRET, STRONG_MODEL_KEY)


@pytest.mark.parametrize(
    "secret,model_key",
    [
        (None, STRONG_MODEL_KEY),
        ("short", STRONG_MODEL_KEY),
        ("testing-only-secret-012345678901234567890", STRONG_MODEL_KEY),
        (STRONG_SECRET, None),
        (STRONG_SECRET, "short"),
        (STRONG_SECRET, "replace-with-a-long-random-string"),
        (STRONG_SECRET, STRONG_SECRET),
    ],
)
def test_production_secrets_reject_unsafe_values(secret, model_key):
    with pytest.raises(RuntimeError):
        validate_production_secrets(secret, model_key)


def test_production_application_factory_fails_without_secrets(monkeypatch):
    monkeypatch.delenv("SENTINELAI_SECRET_KEY", raising=False)
    monkeypatch.delenv("SENTINELAI_MODEL_SIGNING_KEY", raising=False)
    from sentinelai.web import create_app

    with pytest.raises(RuntimeError, match="SECRET_KEY"):
        create_app(testing=False)


def test_previous_model_verification_keys_are_loaded_from_environment(monkeypatch):
    monkeypatch.setenv("SENTINELAI_MODEL_VERIFY_KEYS", "old=old-key-value-012345678901234567890123")
    from sentinelai.web import create_app

    app = create_app(testing=True)
    assert app.config["MODEL_VERIFY_KEYS"]["old"].startswith("old-key-value")
