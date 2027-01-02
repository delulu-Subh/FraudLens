"""Ed25519 signatures for model artifacts loaded by a serving process."""

from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

MANIFEST_SUFFIX = ".manifest.json"


def _artifact_payload(name: str, content: bytes) -> dict[str, Any]:
    return {
        "schema_version": 1,
        "artifact_name": name,
        "artifact_size": len(content),
        "sha256": hashlib.sha256(content).hexdigest(),
    }


def _canonical(payload: dict[str, Any]) -> bytes:
    return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")


def sign_model_artifact(path: str | Path, private_key_file: str | Path) -> Path:
    """Create a detached manifest using an offline Ed25519 private key."""
    artifact = Path(path)
    content = artifact.read_bytes()
    private_key = serialization.load_pem_private_key(
        Path(private_key_file).read_bytes(),
        password=None,
    )
    if not isinstance(private_key, Ed25519PrivateKey):
        raise TypeError("The signing key must be an Ed25519 private key.")
    payload = _artifact_payload(artifact.name, content)
    signature = private_key.sign(_canonical(payload))
    manifest = {
        "payload": payload,
        "signature": base64.b64encode(signature).decode("ascii"),
    }
    manifest_path = Path(f"{artifact}{MANIFEST_SUFFIX}")
    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return manifest_path


def read_verified_model_artifact(path: str | Path, public_key_file: str | Path) -> bytes:
    """Return only the exact in-memory bytes authenticated by the detached signature."""
    artifact = Path(path)
    manifest_path = Path(f"{artifact}{MANIFEST_SUFFIX}")
    if not artifact.is_file() or not manifest_path.is_file():
        raise ValueError("A signed model artifact and detached manifest are required.")
    try:
        content = artifact.read_bytes()
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        payload = manifest["payload"]
        signature = base64.b64decode(manifest["signature"], validate=True)
        public_key = serialization.load_pem_public_key(Path(public_key_file).read_bytes())
        if not isinstance(public_key, Ed25519PublicKey):
            raise ValueError("The verification key must be an Ed25519 public key.")
        if payload != _artifact_payload(artifact.name, content):
            raise ValueError("The model artifact does not match its signed manifest.")
        public_key.verify(signature, _canonical(payload))
        return content
    except (OSError, KeyError, TypeError, ValueError, json.JSONDecodeError, InvalidSignature) as exc:
        raise ValueError("Model artifact signature verification failed.") from exc


def verify_model_artifact(path: str | Path, public_key_file: str | Path) -> None:
    """Fail closed unless the artifact bytes match a valid Ed25519 signature."""
    read_verified_model_artifact(path, public_key_file)
