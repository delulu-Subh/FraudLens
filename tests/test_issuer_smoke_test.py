from __future__ import annotations

import json

import pytest

from fraudlens.cli import build_issuer_smoke_report, build_parser
from fraudlens.feature_provider import FeatureProviderResult


class FakeSignedIssuerProvider:
    feature_map = {
        "amount": "facts.amount",
        "mcc": "facts.mcc",
    }

    def __init__(self, result=None):
        self.result = result or FeatureProviderResult(
            features={"amount": 125.25, "mcc": 5411.0},
            provenance={
                "source_system": "issuer-sandbox",
                "source_record_id": "sandbox-record-1001",
                "source_version": "revision-3",
                "signing_key_id": "issuer-key-2027",
                "source_event_time": "2027-01-02T09:00:00+00:00",
                "source_schema_version": "issuer-v1",
                "source_signed_at": "2027-01-02T09:00:02+00:00",
                "fetched_at": "2027-01-02T09:00:03+00:00",
                "signature_verified": True,
            },
        )
        self.request = None

    def build_features(self, **kwargs):
        self.request = kwargs
        return self.result


def test_issuer_smoke_report_checks_provenance_and_hides_feature_values():
    provider = FakeSignedIssuerProvider()
    report = build_issuer_smoke_report(
        provider,
        tenant_id=12,
        producer_id="producer-public-id",
        transaction_id="sandbox-transaction-1001",
        event_time="2027-01-02T09:00:00Z",
        schema_version="issuer-v1",
        expected_schema_version="issuer-v1",
        expected_feature_columns=["amount", "mcc"],
    )

    assert report["status"] == "PASS"
    assert report["signature_verified"] is True
    assert report["feature_names"] == ["amount", "mcc"]
    assert provider.request["facts"] is None
    assert provider.request["tenant_id"] == 12
    rendered = json.dumps(report)
    assert "125.25" not in rendered
    assert "5411" not in rendered


def test_issuer_smoke_report_rejects_feature_map_model_schema_mismatch():
    provider = FakeSignedIssuerProvider()
    with pytest.raises(ValueError, match="does not exactly match"):
        build_issuer_smoke_report(
            provider,
            tenant_id=12,
            producer_id="producer-public-id",
            transaction_id="sandbox-transaction-1001",
            event_time="2027-01-02T09:00:00Z",
            schema_version="issuer-v1",
            expected_schema_version="issuer-v1",
            expected_feature_columns=["amount", "unexpected"],
        )
    assert provider.request is None


def test_issuer_smoke_report_requires_signed_verified_provenance():
    provider = FakeSignedIssuerProvider(result={"amount": 125.25, "mcc": 5411.0})
    with pytest.raises(ValueError, match="must return signed"):
        build_issuer_smoke_report(
            provider,
            tenant_id=12,
            producer_id="producer-public-id",
            transaction_id="sandbox-transaction-1001",
            event_time="2027-01-02T09:00:00Z",
            schema_version="issuer-v1",
            expected_schema_version="issuer-v1",
            expected_feature_columns=["amount", "mcc"],
        )


def test_issuer_smoke_test_cli_requires_explicit_sandbox_record():
    args = build_parser().parse_args(
        [
            "issuer-smoke-test",
            "--tenant-id",
            "12",
            "--producer-id",
            "producer-public-id",
            "--transaction-id",
            "sandbox-transaction-1001",
            "--event-time",
            "2027-01-02T09:00:00Z",
            "--schema-version",
            "issuer-v1",
        ]
    )

    assert args.command == "issuer-smoke-test"
    assert args.tenant_id == 12
    assert args.schema_version == "issuer-v1"


def test_issuer_smoke_report_rejects_model_schema_version_mismatch_before_request():
    provider = FakeSignedIssuerProvider()
    with pytest.raises(ValueError, match="does not match the model bundle"):
        build_issuer_smoke_report(
            provider,
            tenant_id=12,
            producer_id="producer-public-id",
            transaction_id="sandbox-transaction-1001",
            event_time="2027-01-02T09:00:00Z",
            schema_version="issuer-v2",
            expected_schema_version="issuer-v1",
            expected_feature_columns=["amount", "mcc"],
        )
    assert provider.request is None
