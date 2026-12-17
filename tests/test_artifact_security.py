"""Security tests for authenticated model artifacts."""

from pathlib import Path

import pytest

from sentinelai.security.artifacts import ArtifactSecurityError, ArtifactSigner, load_signed_joblib, verify_signed_artifact, write_signed_joblib


KEY = "artifact-signing-key-012345678901234567890123"


def test_signed_artifact_is_verified_before_loading(tmp_path, monkeypatch):
    path = tmp_path / "model.joblib"
    signer = ArtifactSigner(KEY)
    write_signed_joblib({"safe": True}, path, signer)
    loaded = load_signed_joblib(path, signer, tmp_path, expected_filename="model.joblib")
    assert loaded == {"safe": True}

    path.write_bytes(b"tampered")
    with pytest.raises(ArtifactSecurityError, match="signature|checksum"):
        load_signed_joblib(path, signer, tmp_path, expected_filename="model.joblib")


def test_signing_key_rotation_accepts_old_artifacts_but_writes_new_key(tmp_path):
    old = ArtifactSigner("old-artifact-signing-key-012345678901234567890", "old")
    rotated = ArtifactSigner(KEY, "new", {"old": "old-artifact-signing-key-012345678901234567890"})
    path = tmp_path / "model.joblib"
    write_signed_joblib({"version": 1}, path, old)
    assert load_signed_joblib(path, rotated, tmp_path, expected_filename="model.joblib") == {"version": 1}
    write_signed_joblib({"version": 2}, path, rotated)
    assert ":new:" in path.with_suffix(".joblib.sig").read_text(encoding="ascii")


def test_artifact_paths_reject_traversal_and_symlinks(tmp_path):
    signer = ArtifactSigner(KEY)
    outside = tmp_path / "outside.joblib"
    with pytest.raises(ArtifactSecurityError):
        write_signed_joblib({}, tmp_path / "nested" / ".." / "outside.joblib", signer, tmp_path / "nested", expected_filename="outside.joblib")
    if hasattr(Path, "symlink_to"):
        target = tmp_path / "target.joblib"
        target.write_bytes(b"not-safe")
        link = tmp_path / "model.joblib"
        try:
            link.symlink_to(target)
        except (OSError, NotImplementedError):
            return
        with pytest.raises(ArtifactSecurityError):
            load_signed_joblib(link, signer, tmp_path, expected_filename="model.joblib")


def test_short_signing_keys_are_rejected():
    with pytest.raises(ArtifactSecurityError, match="too short"):
        ArtifactSigner("short")


def test_status_verification_does_not_deserialize_artifact(tmp_path, monkeypatch):
    signer = ArtifactSigner(KEY)
    path = tmp_path / "model.joblib"
    write_signed_joblib({"safe": True}, path, signer)
    monkeypatch.setattr("sentinelai.security.artifacts.joblib.load", lambda *_args: (_ for _ in ()).throw(AssertionError("loaded")))
    assert verify_signed_artifact(path, signer, tmp_path, expected_filename="model.joblib") is True
