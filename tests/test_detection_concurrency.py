"""Regression coverage for uniqueness races during alert persistence."""

from datetime import datetime, timezone

from sqlalchemy.exc import IntegrityError

from sentinelai.detection.engine import DetectionEngine
from sentinelai.detection.rules import DetectionFinding
from sentinelai.persistence import db
from sentinelai.persistence.models import Alert
from sentinelai.web import create_app


def test_unique_constraint_race_is_counted_as_duplicate(monkeypatch):
    app = create_app(testing=True, config_overrides={"SQLALCHEMY_DATABASE_URI": "sqlite:///:memory:"})
    with app.app_context():
        db.create_all()
        finding = DetectionFinding(
            "test_rule", "test_category", "Test", "race", 10, "low", None, None,
            datetime.now(timezone.utc), [1],
        )
        engine = DetectionEngine(rules=())
        original_flush = db.session.flush
        calls = {"count": 0}

        def flush_with_race(*args, **kwargs):
            calls["count"] += 1
            if calls["count"] == 1:
                raise IntegrityError("duplicate", {}, Exception("duplicate"))
            return original_flush(*args, **kwargs)

        monkeypatch.setattr(db.session, "flush", flush_with_race)

        class FindingEngine(DetectionEngine):
            pass

        # Exercise the persistence path through a controlled rule result.
        class Rule:
            def evaluate(self, *_args):
                return [finding]

        result = FindingEngine(rules=(Rule(),)).run()
        assert result.duplicates == 1
        assert result.alerts_created == 0
        assert Alert.query.count() == 0
