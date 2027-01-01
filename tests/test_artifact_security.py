"""Tests for signed model artifact promotion and verification."""

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from fraudlens.artifact_security import sign_model_artifact, verify_model_artifact


def test_ed25519_manifest_verifies_and_detects_artifact_replacement(tmp_path):
    artifact = tmp_path / "model.joblib"
    artifact.write_bytes(b"trusted artifact bytes")
    private_key = Ed25519PrivateKey.generate()
    private_path = tmp_path / "private.pem"
    public_path = tmp_path / "public.pem"
    private_path.write_bytes(private_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ))
    public_path.write_bytes(private_key.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    ))

    manifest = sign_model_artifact(artifact, private_path)
    assert manifest.is_file()
    verify_model_artifact(artifact, public_path)

    artifact.write_bytes(b"replaced artifact bytes")
    with pytest.raises(ValueError, match="signature verification failed"):
        verify_model_artifact(artifact, public_path)


def test_unsigned_artifact_is_rejected(tmp_path):
    artifact = tmp_path / "unsigned.joblib"
    artifact.write_bytes(b"unsigned")
    public_key = tmp_path / "public.pem"
    public_key.write_text("not a key", encoding="utf-8")
    with pytest.raises(ValueError, match="signed model artifact"):
        verify_model_artifact(artifact, public_key)
