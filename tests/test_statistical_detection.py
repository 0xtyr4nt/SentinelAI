"""Stage 09 statistical detection tests."""

from datetime import datetime, timedelta, timezone

from sentinelai.detection.config import DetectionConfig
from sentinelai.detection.engine import DetectionEngine
from sentinelai.detection.statistical import StatisticalDetector, StatisticalModelError
from sentinelai.persistence import db
from sentinelai.persistence.models import Alert, SecurityEvent
from sentinelai.security.artifacts import ArtifactSigner
from sentinelai.web import create_app


TEST_SIGNER = ArtifactSigner("test-model-signing-key-012345678901234567890123")


def make_event(event_id: int, event_type: str = "authentication_success") -> SecurityEvent:
    return SecurityEvent(
        id=event_id,
        event_type=event_type,
        source_ip="192.0.2.10",
        username="alice",
        description=event_type,
        severity="low",
        timestamp=datetime(2026, 12, 17, 10, 0, tzinfo=timezone.utc) + timedelta(minutes=event_id),
    )


def test_statistical_training_requires_minimum_valid_baseline(tmp_path):
    detector = StatisticalDetector(tmp_path / "statistical_detector.joblib", signer=TEST_SIGNER)
    config = DetectionConfig(statistical_minimum_baseline_events=3)
    result = detector.train([make_event(1), make_event(2)], config)
    assert result.status == "insufficient_data"
    assert not (tmp_path / "statistical_detector.joblib").exists()


def test_statistical_detection_skips_malformed_events_safely(tmp_path):
    detector = StatisticalDetector(tmp_path / "statistical_detector.joblib", signer=TEST_SIGNER)
    config = DetectionConfig(statistical_minimum_baseline_events=3)
    malformed = make_event(3)
    malformed.event_type = ""
    result = detector.train([make_event(1), make_event(2), malformed], config)
    assert result.status == "insufficient_data"


def test_statistical_alerts_are_explainable_and_deduplicated(tmp_path):
    app = create_app(testing=True, config_overrides={"SQLALCHEMY_DATABASE_URI": "sqlite:///:memory:"})
    with app.app_context():
        db.create_all()
        events = [make_event(index) for index in range(1, 6)]
        db.session.add_all(events)
        db.session.commit()
        config = DetectionConfig(
            statistical_minimum_baseline_events=5,
            statistical_contamination=0.2,
            statistical_anomaly_threshold=1.0,
        )
        detector = StatisticalDetector(tmp_path / "statistical_detector.joblib", signer=TEST_SIGNER)
        assert detector.train(events, config).status == "trained"
        first = DetectionEngine(config=config, rules=(), statistical_detector=detector).run()
        second = DetectionEngine(config=config, rules=(), statistical_detector=detector).run()
        assert first.statistical_status == "completed"
        assert first.alerts_created == first.statistical_findings
        assert second.alerts_created == 0
        assert second.duplicates == first.statistical_findings
        assert Alert.query.count() == first.statistical_findings
        assert all("IsolationForest decision score" in alert.description for alert in Alert.query.all())


def test_model_checksum_detects_unauthorized_replacement(tmp_path):
    detector = StatisticalDetector(tmp_path / "statistical_detector.joblib", signer=TEST_SIGNER)
    config = DetectionConfig(statistical_minimum_baseline_events=3)
    events = [make_event(index) for index in range(1, 4)]
    assert detector.train(events, config).status == "trained"
    detector.model_path.write_bytes(b"replacement")
    result = detector.detect(events, config)
    assert result.status == "unavailable"
    assert "checksum" in result.reason


def test_model_location_is_restricted_to_expected_filename(tmp_path):
    try:
        StatisticalDetector(tmp_path / "other.joblib")
    except StatisticalModelError as exc:
        assert "approved artifact location" in str(exc)
    else:
        raise AssertionError("unsafe model filename was accepted")
