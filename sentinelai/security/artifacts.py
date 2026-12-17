"""Authenticated, bounded handling of local Joblib artifacts."""

from __future__ import annotations

import hashlib
import hmac
import os
import re
import tempfile
from pathlib import Path
from typing import Any, Callable

import joblib


class ArtifactSecurityError(ValueError):
    """Raised when a model artifact cannot be authenticated safely."""


_KEY_ID = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
_SIGNATURE_PREFIX = "sentinelai-artifact-v1"
MIN_SIGNING_KEY_LENGTH = 32


class ArtifactSigner:
    """Sign and verify artifacts with a dedicated HMAC key ring."""

    def __init__(
        self,
        current_key: str | bytes | None,
        current_key_id: str = "current",
        verification_keys: dict[str, str | bytes] | None = None,
    ) -> None:
        if not isinstance(current_key, (str, bytes)):
            raise ArtifactSecurityError("model signing key is not configured")
        current = self._key_bytes(current_key)
        if len(current) < MIN_SIGNING_KEY_LENGTH:
            raise ArtifactSecurityError("model signing key is too short")
        if not _KEY_ID.fullmatch(current_key_id):
            raise ArtifactSecurityError("model signing key identifier is invalid")
        keys: dict[str, bytes] = {current_key_id: current}
        for key_id, key in (verification_keys or {}).items():
            if not _KEY_ID.fullmatch(key_id):
                raise ArtifactSecurityError("model verification key identifier is invalid")
            key_bytes = self._key_bytes(key)
            if len(key_bytes) < MIN_SIGNING_KEY_LENGTH:
                raise ArtifactSecurityError("model verification key is too short")
            keys[key_id] = key_bytes
        self.current_key_id = current_key_id
        self._keys = keys

    @staticmethod
    def _key_bytes(key: str | bytes) -> bytes:
        return key.encode("utf-8") if isinstance(key, str) else key

    def signature_for(self, payload: bytes) -> str:
        digest = hmac.new(self._keys[self.current_key_id], payload, hashlib.sha256).hexdigest()
        return f"{_SIGNATURE_PREFIX}:{self.current_key_id}:{digest}\n"

    def verify(self, payload: bytes, signature: str) -> None:
        parts = signature.strip().split(":")
        if len(parts) != 3 or parts[0] != _SIGNATURE_PREFIX or not _KEY_ID.fullmatch(parts[1]):
            raise ArtifactSecurityError("model artifact signature is invalid")
        key = self._keys.get(parts[1])
        if key is None:
            raise ArtifactSecurityError("model artifact signing key is unavailable")
        expected = hmac.new(key, payload, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(expected, parts[2]):
            raise ArtifactSecurityError("model artifact signature verification failed")


def _validate_artifact_paths(
    model_path: Path,
    signature_path: Path,
    root: Path,
    expected_filename: str | None = None,
) -> None:
    resolved_root = root.resolve()
    resolved_model = model_path.resolve(strict=False)
    resolved_signature = signature_path.resolve(strict=False)
    if (
        resolved_model.parent != resolved_root
        or resolved_signature.parent != resolved_root
        or (expected_filename is not None and model_path.name != expected_filename)
        or model_path.is_symlink()
        or signature_path.is_symlink()
    ):
        raise ArtifactSecurityError("model artifact path is outside the approved location")


def signed_artifact_path(model_path: str | Path) -> Path:
    """Return the signature sidecar path for an artifact."""
    return Path(model_path).with_suffix(Path(model_path).suffix + ".sig")


def write_signed_joblib(
    artifact: Any,
    model_path: str | Path,
    signer: ArtifactSigner,
    root: str | Path | None = None,
    expected_filename: str | None = None,
) -> None:
    """Atomically write a Joblib artifact and its authenticated signature."""
    path = Path(model_path)
    signature_path = signed_artifact_path(path)
    artifact_root = Path(root) if root is not None else path.parent
    _validate_artifact_paths(path, signature_path, artifact_root, expected_filename)
    artifact_root.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=artifact_root, prefix=".artifact-", suffix=".tmp", delete=False) as temporary:
        temporary_path = Path(temporary.name)
    try:
        joblib.dump(artifact, temporary_path)
        payload = temporary_path.read_bytes()
        signature_path_tmp = temporary_path.with_suffix(".sig.tmp")
        signature_path_tmp.write_text(signer.signature_for(payload), encoding="ascii")
        os.replace(temporary_path, path)
        os.replace(signature_path_tmp, signature_path)
    finally:
        temporary_path.unlink(missing_ok=True)
        signature_path_tmp = locals().get("signature_path_tmp")
        if isinstance(signature_path_tmp, Path):
            signature_path_tmp.unlink(missing_ok=True)


def load_signed_joblib(
    model_path: str | Path,
    signer: ArtifactSigner,
    root: str | Path,
    validator: Callable[[Any], bool] | None = None,
    expected_filename: str | None = None,
) -> Any:
    """Authenticate bytes before loading and optionally validate the object."""
    path = Path(model_path)
    signature_path = signed_artifact_path(path)
    _validate_artifact_paths(path, signature_path, Path(root), expected_filename)
    if not path.is_file() or not signature_path.is_file():
        raise ArtifactSecurityError("signed model artifact is unavailable")
    payload = path.read_bytes()
    signature = signature_path.read_text(encoding="ascii")
    signer.verify(payload, signature)
    try:
        artifact = joblib.load(path)
    except Exception as exc:
        raise ArtifactSecurityError("model artifact could not be loaded") from exc
    if validator is not None and not validator(artifact):
        raise ArtifactSecurityError("model artifact contents are invalid")
    return artifact


def verify_signed_artifact(
    model_path: str | Path,
    signer: ArtifactSigner,
    root: str | Path,
    expected_filename: str | None = None,
) -> bool:
    """Verify artifact bytes and sidecar without deserializing the artifact."""
    path = Path(model_path)
    signature_path = signed_artifact_path(path)
    _validate_artifact_paths(path, signature_path, Path(root), expected_filename)
    if not path.is_file() or not signature_path.is_file():
        return False
    signer.verify(path.read_bytes(), signature_path.read_text(encoding="ascii"))
    return True
