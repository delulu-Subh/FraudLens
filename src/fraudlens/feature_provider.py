"""Trusted feature-provider contracts and a signed issuer REST adapter."""

from __future__ import annotations

import base64
import importlib
import json
import logging
import math
import os
import threading
import time
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Protocol
from urllib.parse import quote, urlsplit

import requests
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import load_pem_public_key
from cryptography.x509.oid import ExtendedKeyUsageOID

from fraudlens.data.sensitive import reject_prohibited_sensitive_columns


class FeatureProviderError(ValueError):
    """Raised when trusted upstream feature enrichment cannot be verified."""


@dataclass(frozen=True)
class FeatureProviderResult:
    """Model features and verified source lineage returned by a trusted adapter."""

    features: dict[str, float]
    provenance: dict[str, Any]


class FeatureProvider(Protocol):
    def build_features(
        self,
        *,
        tenant_id: int,
        producer_id: str,
        transaction_id: str,
        facts: dict[str, Any] | None,
        event_time: str,
        schema_version: str,
    ) -> dict[str, float] | FeatureProviderResult: ...


class DevelopmentFeatureVectorProvider:
    """Non-production adapter for anonymized PCA benchmarks and the local simulator."""

    def build_features(
        self,
        *,
        tenant_id: int,
        producer_id: str,
        transaction_id: str,
        facts: dict[str, Any] | None,
        event_time: str,
        schema_version: str,
    ) -> dict[str, float]:
        values = (facts or {}).get("_development_features")
        if not isinstance(values, dict):
            raise FeatureProviderError("Development feature vector is missing.")
        return values


def _unique_json_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    value: dict[str, Any] = {}
    for key, item in pairs:
        if key in value:
            raise FeatureProviderError("Issuer response contains duplicate JSON keys.")
        value[key] = item
    return value


def _canonical_json(value: dict[str, Any]) -> bytes:
    try:
        return json.dumps(
            value,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        ).encode("utf-8")
    except (TypeError, ValueError):
        raise FeatureProviderError("Issuer response cannot be canonicalized for signature verification.") from None


def _parse_aware_timestamp(value: Any, field_name: str) -> datetime:
    if not isinstance(value, str):
        raise FeatureProviderError(f"Issuer response has an invalid {field_name}.")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        raise FeatureProviderError(f"Issuer response has an invalid {field_name}.") from None
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise FeatureProviderError(f"Issuer response {field_name} must include a timezone.")
    return parsed.astimezone(UTC)


def _normalize_timestamp(value: str) -> str:
    return _parse_aware_timestamp(value, "event_time").isoformat()


MAX_ISSUER_JSON_NESTING_DEPTH = 32


def _validate_issuer_mtls_material(
    client_certificate_file: str | Path,
    client_key_file: str | Path,
    ca_file: str | Path,
) -> None:
    """Fail closed on malformed, mismatched or expired issuer mTLS credentials."""
    try:
        client_certificate = x509.load_pem_x509_certificate(
            Path(client_certificate_file).read_bytes()
        )
        client_private_key = serialization.load_pem_private_key(
            Path(client_key_file).read_bytes(),
            password=None,
        )
        issuer_ca = x509.load_pem_x509_certificate(Path(ca_file).read_bytes())
        client_eku = client_certificate.extensions.get_extension_for_class(
            x509.ExtendedKeyUsage
        ).value
        ca_constraints = issuer_ca.extensions.get_extension_for_class(
            x509.BasicConstraints
        ).value
    except (OSError, ValueError, TypeError, x509.ExtensionNotFound):
        raise RuntimeError(
            "Issuer mTLS certificate, private key or CA bundle is invalid."
        ) from None

    now = datetime.now(UTC)
    if not (
        client_certificate.not_valid_before_utc <= now < client_certificate.not_valid_after_utc
    ):
        raise RuntimeError("Issuer mTLS client certificate is expired or not yet valid.")
    if not (
        issuer_ca.not_valid_before_utc <= now < issuer_ca.not_valid_after_utc
        and ca_constraints.ca
    ):
        raise RuntimeError("Issuer CA certificate is not a currently valid CA certificate.")
    if ExtendedKeyUsageOID.CLIENT_AUTH not in client_eku:
        raise RuntimeError("Issuer mTLS client certificate must include the clientAuth EKU.")

    certificate_public_key = client_certificate.public_key().public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    private_key_public_key = client_private_key.public_key().public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    if certificate_public_key != private_key_public_key:
        raise RuntimeError("Issuer mTLS client certificate does not match its private key.")


def _reject_sensitive_nested(value: Any) -> None:
    """Reject prohibited fields iteratively and bound the accepted JSON tree depth."""
    pending: list[tuple[Any, int]] = [(value, 0)]
    while pending:
        current, depth = pending.pop()
        if depth > MAX_ISSUER_JSON_NESTING_DEPTH:
            raise FeatureProviderError(
                "Issuer response nesting exceeds the 32-level contract limit."
            )
        if isinstance(current, dict):
            try:
                reject_prohibited_sensitive_columns(current.keys())
            except ValueError:
                raise FeatureProviderError(
                    "Issuer response contains prohibited payment or authentication fields."
                ) from None
            pending.extend((child, depth + 1) for child in current.values())
        elif isinstance(current, list):
            pending.extend((child, depth + 1) for child in current)


def validate_provider_output(features: Any, feature_columns: list[str]) -> dict[str, float]:
    if not isinstance(features, dict):
        raise FeatureProviderError("Feature provider returned an invalid result.")
    reject_prohibited_sensitive_columns(features.keys())
    if set(features) != set(feature_columns):
        raise FeatureProviderError("Feature provider output does not match the approved model schema.")
    normalized: dict[str, float] = {}
    for name in feature_columns:
        value = features[name]
        if isinstance(value, bool):
            raise FeatureProviderError("Feature provider returned non-numeric data.")
        try:
            number = float(value)
        except (TypeError, ValueError):
            raise FeatureProviderError("Feature provider returned non-numeric data.") from None
        if not math.isfinite(number):
            raise FeatureProviderError("Feature provider returned non-finite data.")
        normalized[name] = number
    return normalized


def validate_provider_result(
    result: Any,
    feature_columns: list[str],
    *,
    require_provenance: bool,
) -> tuple[dict[str, float], dict[str, Any] | None]:
    """Normalize features and enforce signed lineage for production providers."""
    if isinstance(result, FeatureProviderResult):
        provenance = result.provenance
        required = (
            "source_system",
            "source_record_id",
            "source_version",
            "signing_key_id",
            "source_event_time",
            "source_schema_version",
            "source_signed_at",
            "fetched_at",
            "signature_verified",
        )
        if not isinstance(provenance, dict) or any(key not in provenance for key in required):
            raise FeatureProviderError("Trusted provider returned incomplete provenance metadata.")
        if provenance.get("signature_verified") is not True:
            raise FeatureProviderError("Trusted provider did not verify upstream source authenticity.")
        for key in required[:-1]:
            if not isinstance(provenance.get(key), str) or not provenance[key].strip():
                raise FeatureProviderError("Trusted provider returned invalid source lineage.")
        normalized = validate_provider_output(result.features, feature_columns)
        # Copy only the approved lineage envelope into persistent storage.
        safe_provenance = {key: provenance[key] for key in required}
        return normalized, safe_provenance
    if require_provenance:
        raise FeatureProviderError(
            "Production feature providers must return signed features and source provenance."
        )
    return validate_provider_output(result, feature_columns), None


class _IssuerCircuitBreaker:
    """Thread-safe, per-process circuit breaker for issuer availability failures."""

    def __init__(
        self,
        *,
        failure_threshold: int = 5,
        reset_timeout_seconds: float = 30.0,
        clock=None,
    ):
        if (
            isinstance(failure_threshold, bool)
            or not isinstance(failure_threshold, int)
            or not 1 <= failure_threshold <= 20
        ):
            raise RuntimeError("Issuer circuit-breaker failure threshold must be between 1 and 20.")
        try:
            reset_timeout = float(reset_timeout_seconds)
        except (TypeError, ValueError):
            raise RuntimeError("Issuer circuit-breaker reset timeout must be numeric.") from None
        if not math.isfinite(reset_timeout) or not 1.0 <= reset_timeout <= 300.0:
            raise RuntimeError("Issuer circuit-breaker reset timeout must be between 1 and 300 seconds.")
        self.failure_threshold = failure_threshold
        self.reset_timeout_seconds = reset_timeout
        self._clock = clock or time.monotonic
        self._lock = threading.Lock()
        self._failure_count = 0
        self._opened_at: float | None = None
        self._probe_in_flight = False

    def before_call(self) -> None:
        now = self._clock()
        with self._lock:
            if self._opened_at is None:
                return
            if now - self._opened_at < self.reset_timeout_seconds:
                raise FeatureProviderError("Issuer source circuit is open; retry later.")
            if self._probe_in_flight:
                raise FeatureProviderError("Issuer source circuit is half-open; recovery probe is in progress.")
            self._probe_in_flight = True

    def record_success(self) -> None:
        with self._lock:
            self._failure_count = 0
            self._opened_at = None
            self._probe_in_flight = False

    def record_failure(self) -> None:
        now = self._clock()
        with self._lock:
            self._failure_count += 1
            self._probe_in_flight = False
            if self._failure_count >= self.failure_threshold:
                self._opened_at = now


class SignedIssuerRestFeatureProvider:
    """Fetch canonical issuer facts over mTLS and verify an Ed25519-signed response.

    The provider contract is intentionally generic. An issuer/processor must implement
    the documented endpoint and sign the full response record using the configured key.
    """

    def __init__(
        self,
        *,
        base_url: str,
        service_token: str,
        source_system: str,
        response_public_key_file: str | Path,
        response_key_id: str,
        feature_map: dict[str, str],
        client_certificate_file: str | Path,
        client_key_file: str | Path,
        ca_file: str | Path,
        timeout_seconds: float = 5.0,
        circuit_breaker_failure_threshold: int = 5,
        circuit_breaker_reset_timeout_seconds: float = 30.0,
        request_get=None,
    ):
        parsed = urlsplit(base_url)
        if (
            parsed.scheme != "https"
            or not parsed.hostname
            or parsed.username
            or parsed.password
            or parsed.query
            or parsed.fragment
        ):
            raise RuntimeError("Issuer API base URL must be HTTPS without embedded credentials or query strings.")
        if len(service_token) < 32:
            raise RuntimeError("Issuer service token must contain at least 32 characters.")
        if not source_system or len(source_system) > 80:
            raise RuntimeError("Issuer source-system identifier must be 1-80 characters.")
        if not response_key_id or len(response_key_id) > 80:
            raise RuntimeError("Issuer response key ID must be 1-80 characters.")
        if not 0.5 <= float(timeout_seconds) <= 15:
            raise RuntimeError("Issuer API timeout must be between 0.5 and 15 seconds.")
        if not isinstance(feature_map, dict) or not feature_map:
            raise RuntimeError("Issuer feature map must be a non-empty JSON object.")
        reject_prohibited_sensitive_columns(feature_map.keys())
        for feature_name, path in feature_map.items():
            if (
                not isinstance(feature_name, str)
                or not feature_name
                or not isinstance(path, str)
                or not path.startswith("facts.")
                or any(not segment.replace("_", "").isalnum() for segment in path.split("."))
            ):
                raise RuntimeError("Issuer feature map values must be safe dotted paths under facts.")
        for path in (response_public_key_file, client_certificate_file, client_key_file, ca_file):
            if not Path(path).is_file():
                raise RuntimeError("An issuer trust or mTLS certificate file is missing.")
        _validate_issuer_mtls_material(
            client_certificate_file,
            client_key_file,
            ca_file,
        )

        try:
            public_key = load_pem_public_key(Path(response_public_key_file).read_bytes())
        except (OSError, ValueError):
            raise RuntimeError("Issuer response verification key could not be loaded.") from None
        if not isinstance(public_key, Ed25519PublicKey):
            raise RuntimeError("Issuer response verification key must be Ed25519.")

        self.base_url = base_url.rstrip("/")
        self.service_token = service_token
        self.source_system = source_system
        self.response_key_id = response_key_id
        self.public_key = public_key
        self.feature_map = dict(feature_map)
        self.client_certificate = (str(client_certificate_file), str(client_key_file))
        self.ca_file = str(ca_file)
        self.timeout_seconds = float(timeout_seconds)
        self.circuit_breaker = _IssuerCircuitBreaker(
            failure_threshold=circuit_breaker_failure_threshold,
            reset_timeout_seconds=circuit_breaker_reset_timeout_seconds,
        )
        # requests.Session is not generally safe to share across threads. Keep one
        # pooled session per worker thread while tracking them for orderly shutdown.
        self._session_local = threading.local()
        self._sessions: dict[int, requests.Session] = {}
        self._sessions_lock = threading.Lock()
        self._closed = False
        self.request_get = request_get or self._request_get

    def _request_get(self, url: str, **kwargs):
        with self._sessions_lock:
            if self._closed:
                raise FeatureProviderError("Issuer provider HTTP client is closed.")
            session = getattr(self._session_local, "session", None)
            if session is None:
                session = requests.Session()
                adapter = requests.adapters.HTTPAdapter(
                    pool_connections=2,
                    pool_maxsize=1,
                    max_retries=0,
                    pool_block=True,
                )
                session.mount("https://", adapter)
                self._sessions[id(session)] = session
                self._session_local.session = session
        return session.get(url, **kwargs)

    def close(self) -> None:
        """Close all thread-local HTTP sessions after in-flight work has drained."""
        with self._sessions_lock:
            if self._closed:
                return
            self._closed = True
            sessions = tuple(self._sessions.values())
            self._sessions.clear()
        for session in sessions:
            try:
                session.close()
            except Exception as exc:
                # Log only the exception class; transport details may contain sensitive data.
                logging.getLogger(__name__).warning(
                    "Issuer provider HTTP session shutdown failed (%s).",
                    type(exc).__name__,
                )

    def __enter__(self):
        with self._sessions_lock:
            if self._closed:
                raise FeatureProviderError("Issuer provider HTTP client is closed.")
        return self

    def __exit__(self, exc_type, exc_value, traceback) -> None:
        self.close()

    @classmethod
    def from_env(cls) -> SignedIssuerRestFeatureProvider:
        mapping_raw = os.getenv("FRAUDLENS_ISSUER_FEATURE_MAP_JSON", "")
        try:
            feature_map = json.loads(mapping_raw)
        except json.JSONDecodeError:
            raise RuntimeError("FRAUDLENS_ISSUER_FEATURE_MAP_JSON must be valid JSON.") from None
        try:
            timeout = float(os.getenv("FRAUDLENS_ISSUER_API_TIMEOUT_SECONDS", "5"))
            circuit_reset_timeout = float(
                os.getenv("FRAUDLENS_ISSUER_CIRCUIT_RESET_TIMEOUT_SECONDS", "30")
            )
            circuit_failure_threshold = int(
                os.getenv("FRAUDLENS_ISSUER_CIRCUIT_FAILURE_THRESHOLD", "5")
            )
        except ValueError:
            raise RuntimeError("Issuer timeout and circuit-breaker settings must be numeric integers or floats.") from None
        return cls(
            base_url=os.getenv("FRAUDLENS_ISSUER_API_BASE_URL", ""),
            service_token=os.getenv("FRAUDLENS_ISSUER_API_TOKEN", ""),
            source_system=os.getenv("FRAUDLENS_ISSUER_SOURCE_SYSTEM", ""),
            response_public_key_file=os.getenv("FRAUDLENS_ISSUER_RESPONSE_PUBLIC_KEY_FILE", ""),
            response_key_id=os.getenv("FRAUDLENS_ISSUER_RESPONSE_KEY_ID", ""),
            feature_map=feature_map,
            client_certificate_file=os.getenv("FRAUDLENS_ISSUER_CLIENT_CERT_FILE", ""),
            client_key_file=os.getenv("FRAUDLENS_ISSUER_CLIENT_KEY_FILE", ""),
            ca_file=os.getenv("FRAUDLENS_ISSUER_CA_FILE", ""),
            timeout_seconds=timeout,
            circuit_breaker_failure_threshold=circuit_failure_threshold,
            circuit_breaker_reset_timeout_seconds=circuit_reset_timeout,
        )

    def build_features(
        self,
        *,
        tenant_id: int,
        producer_id: str,
        transaction_id: str,
        facts: dict[str, Any] | None,
        event_time: str,
        schema_version: str,
    ) -> FeatureProviderResult:
        if facts:
            raise FeatureProviderError("Issuer adapter does not accept client-supplied facts.")
        url = (
            f"{self.base_url}/v1/tenants/{tenant_id}/producers/"
            f"{quote(producer_id, safe='')}/transactions/{quote(transaction_id, safe='')}"
        )
        self.circuit_breaker.before_call()
        response = None
        try:
            response = self.request_get(
                url,
                params={"event_time": event_time, "schema_version": schema_version},
                headers={
                    "Authorization": f"Bearer {self.service_token}",
                    "Accept": "application/json",
                    "Cache-Control": "no-store",
                },
                cert=self.client_certificate,
                verify=self.ca_file,
                timeout=(3.0, self.timeout_seconds),
                allow_redirects=False,
                stream=True,
            )
            if response.status_code == 200:
                self.circuit_breaker.record_success()
            elif response.status_code == 429 or response.status_code >= 500:
                self.circuit_breaker.record_failure()
                raise FeatureProviderError("Issuer source is temporarily unavailable.")
            else:
                self.circuit_breaker.record_success()
                raise FeatureProviderError("Issuer source returned an unexpected HTTP status.")
            response.raise_for_status()
            content = bytearray()
            for chunk in response.iter_content(chunk_size=16 * 1024):
                if not chunk:
                    continue
                content.extend(chunk)
                if len(content) > 1024 * 1024:
                    raise FeatureProviderError("Issuer response exceeds the 1 MiB contract limit.")
            envelope = json.loads(bytes(content), object_pairs_hook=_unique_json_object)
        except FeatureProviderError:
            raise
        except (requests.RequestException, OSError, ValueError, RecursionError):
            self.circuit_breaker.record_failure()
            raise FeatureProviderError("Issuer source lookup failed or returned invalid JSON.") from None
        finally:
            if response is not None:
                response.close()

        if not isinstance(envelope, dict):
            raise FeatureProviderError("Issuer response must be a signed JSON object.")
        signature_text = envelope.get("signature")
        key_id = envelope.get("key_id")
        if key_id != self.response_key_id or not isinstance(signature_text, str):
            raise FeatureProviderError("Issuer signing key ID is not trusted.")
        signed_payload = dict(envelope)
        signed_payload.pop("signature", None)
        try:
            signature = base64.b64decode(signature_text, validate=True)
            self.public_key.verify(signature, _canonical_json(signed_payload))
        except Exception:
            raise FeatureProviderError("Issuer response signature verification failed.") from None

        if (
            envelope.get("source_system") != self.source_system
            or envelope.get("tenant_id") != tenant_id
            or envelope.get("producer_id") != producer_id
            or envelope.get("transaction_id") != transaction_id
            or envelope.get("schema_version") != schema_version
        ):
            raise FeatureProviderError("Issuer response identity or schema does not match the request.")

        source_event_time = _normalize_timestamp(envelope.get("event_time"))
        if source_event_time != _normalize_timestamp(event_time):
            raise FeatureProviderError("Issuer event time does not match the canonical event.")
        signed_at = _parse_aware_timestamp(envelope.get("signed_at"), "signed_at")
        now = datetime.now(UTC)
        age = (now - signed_at).total_seconds()
        if age > 300 or age < -60:
            raise FeatureProviderError("Issuer response signature is outside the permitted freshness window.")

        record_id = envelope.get("record_id")
        record_version = envelope.get("record_version")
        facts_payload = envelope.get("facts")
        if (
            not isinstance(record_id, str)
            or not record_id
            or len(record_id) > 255
            or not isinstance(record_version, str)
            or not record_version
            or len(record_version) > 80
            or not isinstance(facts_payload, dict)
            or len(facts_payload) > 128
        ):
            raise FeatureProviderError("Issuer response is missing source record metadata or facts.")
        _reject_sensitive_nested(facts_payload)

        features: dict[str, float] = {}
        for feature_name, path in self.feature_map.items():
            current: Any = {"facts": facts_payload}
            for segment in path.split("."):
                if not isinstance(current, dict) or segment not in current:
                    raise FeatureProviderError("Issuer response is missing a mapped feature field.")
                current = current[segment]
            if isinstance(current, bool):
                raise FeatureProviderError("Issuer returned a non-numeric feature.")
            try:
                number = float(current)
            except (TypeError, ValueError):
                raise FeatureProviderError("Issuer returned a non-numeric feature.") from None
            if not math.isfinite(number):
                raise FeatureProviderError("Issuer returned a non-finite feature.")
            features[feature_name] = number

        return FeatureProviderResult(
            features=features,
            provenance={
                "source_system": self.source_system,
                "source_record_id": record_id,
                "source_version": record_version,
                "signing_key_id": key_id,
                "source_event_time": source_event_time,
                "source_schema_version": schema_version,
                "source_signed_at": signed_at.isoformat(),
                "fetched_at": now.isoformat(),
                "signature_verified": True,
            },
        )


def create_issuer_feature_provider() -> SignedIssuerRestFeatureProvider:
    """Factory for FRAUDLENS_FEATURE_PROVIDER=fraudlens.feature_provider:create_issuer_feature_provider."""
    return SignedIssuerRestFeatureProvider.from_env()


def load_feature_provider(specification: str) -> FeatureProvider:
    """Load an installed trusted adapter using module:factory syntax."""
    module_name, separator, attribute = specification.partition(":")
    if not separator or not module_name or not attribute:
        raise RuntimeError("FRAUDLENS_FEATURE_PROVIDER must use module:factory syntax.")
    module = importlib.import_module(module_name)
    factory = getattr(module, attribute)
    provider = factory() if callable(factory) else factory
    if not callable(getattr(provider, "build_features", None)):
        raise RuntimeError("Configured feature provider must implement build_features(...).")
    return provider
