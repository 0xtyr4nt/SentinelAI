"""Checks for the project scaffold and the Stage 03 dependency boundary.

HTTP behavior is covered in test_health.py. These tests confirm the files
that must stay present and keep later-stage libraries out of requirements.txt.
"""

from pathlib import Path

import sentinelai

ROOT = Path(__file__).resolve().parents[1]

REQUIRED_FILES = (
    "README.md",
    "LICENSE",
    ".gitignore",
    ".env.example",
    "requirements.txt",
    "requirements.lock",
    "pytest.ini",
    "docs/architecture.md",
    "docs/deployment.md",
    "docs/deployment.md",
    "sentinelai/__init__.py",
    "sentinelai/security/__init__.py",
    "sentinelai/security/artifacts.py",
    "sentinelai/security/audit.py",
    "sentinelai/security/backup.py",
    "sentinelai/security/config.py",
    "sentinelai/security/rate_limit.py",
    "sentinelai/api/__init__.py",
    "sentinelai/api/health.py",
    "sentinelai/api/detection.py",
    "sentinelai/api/alerts.py",
    "sentinelai/api/ml.py",
    "sentinelai/detection/__init__.py",
    "sentinelai/detection/config.py",
    "sentinelai/detection/scoring.py",
    "sentinelai/detection/rules.py",
    "sentinelai/detection/engine.py",
    "sentinelai/detection/statistical.py",
    "sentinelai/ml/__init__.py",
    "sentinelai/ml/dataset.py",
    "sentinelai/ml/features.py",
    "sentinelai/ml/training.py",
    "sentinelai/ml/prediction.py",
    "sentinelai/ml/data/training_events.csv",
    "sentinelai/domain/__init__.py",
    "sentinelai/ingestion/__init__.py",
    "sentinelai/ingestion/models.py",
    "sentinelai/ingestion/collectors.py",
    "sentinelai/ingestion/parser.py",
    "sentinelai/ingestion/service.py",
    "sentinelai/ingestion/samples/security.log",
    "sentinelai/integrations/__init__.py",
    "sentinelai/integrations/base.py",
    "sentinelai/integrations/models.py",
    "sentinelai/integrations/elasticsearch.py",
    "sentinelai/integrations/splunk.py",
    "sentinelai/integrations/export_service.py",
    "sentinelai/api/integrations.py",
    "sentinelai/persistence/__init__.py",
    "sentinelai/services/__init__.py",
    "sentinelai/web/__init__.py",
    "sentinelai/auth/__init__.py",
    "sentinelai/auth/decorators.py",
    "sentinelai/auth/routes.py",
    "sentinelai/web/config.py",
    "sentinelai/web/alerts.py",
    "sentinelai/web/templates/base.html",
    "sentinelai/web/templates/auth/login.html",
    "sentinelai/web/templates/alerts/list.html",
    "sentinelai/web/templates/alerts/detail.html",
    "sentinelai/web/templates/alerts/error.html",
    "sentinelai/web/static/css/soc.css",
    "tests/test_health.py",
    "tests/test_auth.py",
    "tests/test_detection.py",
    "tests/test_statistical_detection.py",
    "tests/test_integrations.py",
    "tests/test_artifact_security.py",
    "tests/test_integration_response_limits.py",
    "tests/test_security_config.py",
    "tests/test_security_logging.py",
    "tests/test_migrations_and_backup.py",
    "tests/test_detection_concurrency.py",
    "tests/test_splunk_integration.py",
    "tests/test_ml.py",
    "tests/test_web_alerts.py",
    "tests/test_project_layout.py",
)

# Packages used through Stage 10.
ALLOWED_DISTRIBUTIONS = frozenset({
    "flask", "flask-sqlalchemy", "sqlalchemy", "pywin32", "pytest",
    "pandas", "numpy", "scikit-learn", "joblib", "flask-login", "flask-wtf",
})

# Direct requirement names that belong to later stages.
DEFERRED_DISTRIBUTIONS = (
    # No later-stage distributions are currently declared.
)


def _requirement_names(text: str) -> set[str]:
    names: set[str] = set()
    for raw_line in text.splitlines():
        line = raw_line.split("#", 1)[0].split(";", 1)[0].strip().lower()
        if not line:
            continue
        for separator in ("==", ">=", "<=", "~=", "!=", ">", "<", "["):
            line = line.split(separator, 1)[0]
        names.add(line.strip())
    return names


def test_required_files_exist() -> None:
    missing = [relative for relative in REQUIRED_FILES if not (ROOT / relative).is_file()]
    assert missing == []


def test_package_reports_scaffold_version() -> None:
    assert sentinelai.__version__ == "0.1.0"


def test_requirements_match_the_current_stage() -> None:
    names = _requirement_names((ROOT / "requirements.txt").read_text(encoding="utf-8"))
    assert names == ALLOWED_DISTRIBUTIONS
    assert names.isdisjoint(DEFERRED_DISTRIBUTIONS)


def test_env_example_has_no_live_secret_prefix() -> None:
    """Placeholders only: reject values that look like committed live credentials."""
    text = (ROOT / ".env.example").read_text(encoding="utf-8")
    assert "replace-with-a-long-random-string" in text
    assert "SENTINELAI_SPLUNK_HEC_TOKEN=replace-with-a-long-random-string" in text
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or "=" not in stripped:
            continue
        value = stripped.split("=", 1)[1]
        assert not value.lower().startswith("sk-")
        assert "changeme-" not in value.lower()


def test_lockfile_is_exact_and_hash_pinned() -> None:
    text = (ROOT / "requirements.lock").read_text(encoding="utf-8")
    assert "==" in text
    assert "--hash=sha256:" in text
