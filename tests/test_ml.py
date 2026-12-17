"""Stage 06 dataset, training, persistence, prediction, and API tests."""

from pathlib import Path

import pandas as pd
import pytest

from sentinelai.ml.dataset import FEATURE_COLUMNS, load_training_dataset, validate_training_dataset
from sentinelai.ml.features import FeatureExtractor
from sentinelai.ml.prediction import ModelNotFoundError, PredictionService
from sentinelai.ml.training import ModelTrainer, split_dataset
from sentinelai.security.artifacts import ArtifactSigner
from sentinelai.web import create_app
from tests.conftest import login_client


TEST_SIGNER = ArtifactSigner("test-model-signing-key-012345678901234567890123")


def test_training_dataset_is_labeled_and_duplicate_free():
    frame = load_training_dataset()
    assert len(frame) == 30
    assert frame["label"].nunique() == 5
    assert frame["event_id"].is_unique


def test_dataset_validation_rejects_duplicate_records():
    frame = load_training_dataset()
    duplicate = pd.concat([frame, frame.iloc[[0]]], ignore_index=True)
    with pytest.raises(ValueError, match="duplicate"):
        validate_training_dataset(duplicate)


def test_stratified_split_has_no_event_id_leakage():
    train, test = split_dataset(load_training_dataset())
    assert not set(train["event_id"]).intersection(test["event_id"])
    assert set(train["label"]) == set(test["label"])


def test_feature_extraction_does_not_use_raw_ip_and_handles_missing_values():
    frame = FeatureExtractor().to_frame([{
        "event_type": "authentication_failure",
        "description": "Failed password",
        "severity": "medium",
        "source_ip": "8.8.8.8",
        "username": None,
    }])
    assert "source_ip" not in frame.columns
    assert set(FEATURE_COLUMNS) == set(frame.columns)
    assert frame.loc[0, "username_present"] == 0


def test_training_saves_and_reloads_model(tmp_path):
    path = tmp_path / "threat_classifier.joblib"
    result = ModelTrainer(path, TEST_SIGNER).train()
    assert path.is_file()
    assert result.train_size > result.test_size
    assert 0 <= result.metrics["accuracy"] <= 1
    prediction = PredictionService(path, TEST_SIGNER).predict({
        "event_type": "authentication_failure",
        "description": "Failed password repeated login attempt",
        "severity": "medium",
        "source_ip": "8.8.8.8",
        "username": "admin",
        "failed_login_count": 5,
        "event_frequency": 5,
    })
    assert prediction["category"] == "brute_force_activity"
    assert "confidence" in prediction


def test_missing_model_is_understandable(tmp_path):
    with pytest.raises(ModelNotFoundError, match="not found"):
        PredictionService(tmp_path / "missing.joblib").predict({"event_type": "authentication_success"})


def test_ml_api_requires_auth_for_training_and_supports_prediction(tmp_path):
    app = create_app(testing=True, config_overrides={
        "ML_MODEL_PATH": str(tmp_path / "threat_classifier.joblib"),
        "ML_ADMIN_TOKEN": "test-token",
        "SQLALCHEMY_DATABASE_URI": "sqlite:///:memory:",
    })
    client = login_client(app)
    assert client.post("/api/v1/ml/train", json={}).status_code == 403
    status = client.get("/api/v1/ml/status")
    assert status.status_code == 200
    assert status.get_json()["available"] is False
    train = client.post("/api/v1/ml/train", json={}, headers={"X-SentinelAI-ML-Token": "test-token"})
    assert train.status_code == 200
    assert train.get_json()["metrics"]["synthetic_data"] is True
    predict = client.post("/api/v1/ml/predict", json={
        "event_type": "authentication_success",
        "description": "Accepted password for alice",
        "severity": "low",
        "source_ip": "192.0.2.10",
        "username": "alice",
    })
    assert predict.status_code == 200
    assert predict.get_json()["category"] == "normal_activity"
    assert "not a guaranteed probability" in predict.get_json()["confidence_note"]


def test_ml_training_requires_admin_session_even_with_token(tmp_path):
    app = create_app(testing=True, config_overrides={
        "ML_MODEL_PATH": str(tmp_path / "threat_classifier.joblib"),
        "ML_ADMIN_TOKEN": "test-token",
        "SQLALCHEMY_DATABASE_URI": "sqlite:///:memory:",
    })
    with app.app_context():
        from sentinelai.persistence import db
        from sentinelai.persistence.models import User
        db.create_all()
        user = User(username="analyst", role="analyst")
        user.set_password("test-password-123")
        db.session.add(user)
        db.session.commit()
    client = app.test_client()
    response = client.post("/login", data={"username": "analyst", "password": "test-password-123"})
    assert response.status_code == 302
    assert client.post("/api/v1/ml/train", json={}, headers={"X-SentinelAI-ML-Token": "test-token"}).status_code == 403


def test_ml_prediction_validates_input_and_missing_model_api(tmp_path):
    app = create_app(testing=True, config_overrides={"ML_MODEL_PATH": str(tmp_path / "missing.joblib")})
    client = login_client(app)
    assert client.post("/api/v1/ml/predict", json=[]).status_code == 400
    assert client.post("/api/v1/ml/predict", json={"description": "event"}).status_code == 503


def test_ml_admin_token_is_read_from_process_environment(monkeypatch, tmp_path):
    monkeypatch.setenv("SENTINELAI_ML_ADMIN_TOKEN", "environment-token")
    app = create_app(testing=True, config_overrides={"ML_MODEL_PATH": str(tmp_path / "threat_classifier.joblib")})
    assert app.config["ML_ADMIN_TOKEN"] == "environment-token"
