"""Trusted feature-provider contract for serving-time enrichment."""

from __future__ import annotations

import importlib
import math
from typing import Any, Protocol

from fraudlens.data.sensitive import reject_prohibited_sensitive_columns


class FeatureProviderError(ValueError):
    pass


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
    ) -> dict[str, float]: ...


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


def validate_provider_output(features: Any, feature_columns: list[str]) -> dict[str, float]:
    if not isinstance(features, dict):
        raise FeatureProviderError("Feature provider returned an invalid result.")
    reject_prohibited_sensitive_columns(features.keys())
    if set(features) != set(feature_columns):
        raise FeatureProviderError("Feature provider output does not match the approved model schema.")
    normalized: dict[str, float] = {}
    for name in feature_columns:
        try:
            value = float(features[name])
        except (TypeError, ValueError):
            raise FeatureProviderError("Feature provider returned non-numeric data.") from None
        if not math.isfinite(value):
            raise FeatureProviderError("Feature provider returned non-finite data.")
        normalized[name] = value
    return normalized
