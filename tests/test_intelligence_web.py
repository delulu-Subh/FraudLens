from __future__ import annotations

from io import BytesIO
from pathlib import Path

import joblib
import numpy as np
import pytest
from sqlalchemy import select

from fraudlens.config import Settings
from fraudlens.storage import FinancialInvestigation, FinancialInvestigationFinding


class MinimalModel:
    def predict_proba(self, frame):
        score = np.full(len(frame), 0.1, dtype=float)
        return np.column_stack([1 - score, score])


def make_app(tmp_path: Path):
    pytest.importorskip("flask")
    pytest.importorskip("flask_login")
    pytest.importorskip("flask_wtf")
    pytest.importorskip("flask_limiter")
    from fraudlens.security import create_local_user
    from fraudlens.storage import create_producer_credential
    from fraudlens.web.app import create_app

    bundle = tmp_path / "bundle.joblib"
    joblib.dump(
        {
            "format_version": 1,
            "champion": "baseline",
            "models": {"baseline": MinimalModel()},
            "feature_columns": ["Amount", "Time"],
            "target_column": "Class",
            "thresholds": {"baseline": 0.5},
            "validation_scores": {"baseline": np.array([0.1, 0.2, 0.3, 0.5])},
            "validation_quantiles": {"baseline": [0.2, 0.5, 0.8]},
            "background_features": None,
            "feature_schema_version": "legacy-pca-v1",
        },
        bundle,
    )
    settings = Settings(
        data_dir=tmp_path / "data",
        artifact_dir=tmp_path / "artifacts",
        report_dir=tmp_path / "reports",
        model_bundle=bundle,
        database_url=f"sqlite:///{tmp_path / 'fraudlens.sqlite'}",
        secret_key="test-secret-only",
        environment="testing",
    )
    app = create_app(settings)
    app.config.update(TESTING=True, WTF_CSRF_ENABLED=False)
    sessions = app.extensions["fraudlens_session_factory"]
    create_local_user(
        sessions,
        username="analyst",
        password="test-passphrase-strong-123",
        role="fraud_analyst",
    )
    create_producer_credential(sessions, tenant_slug="default", name="test producer")
    return app


def test_intelligence_workspace_requires_authenticated_analyst(tmp_path: Path):
    app = make_app(tmp_path)
    client = app.test_client()
    assert client.get("/intelligence").status_code == 302

    assert client.post(
        "/login",
        data={"username": "analyst", "password": "test-passphrase-strong-123"},
    ).status_code == 302
    assert client.get("/intelligence").status_code == 200


def test_intelligence_upload_persists_investigation_and_allows_review(tmp_path: Path):
    app = make_app(tmp_path)
    client = app.test_client()
    client.post(
        "/login",
        data={"username": "analyst", "password": "test-passphrase-strong-123"},
    )
    csv = (
        b"transaction_id,event_time,source_account,destination_account,amount,currency\n"
        b"X-1,2026-10-01T00:00:00+00:00,A,B,100,INR\n"
        b"X-2,2026-10-01T01:00:00+00:00,B,C,100,INR\n"
        b"X-3,2026-10-01T02:00:00+00:00,C,A,100,INR\n"
    )
    response = client.post(
        "/intelligence",
        data={"title": "Circular flow review", "file": (BytesIO(csv), "ledger.csv")},
        content_type="multipart/form-data",
    )
    assert response.status_code == 302
    detail_path = response.headers["Location"]
    detail = client.get(detail_path)
    assert detail.status_code == 200
    assert b"SHORT_CIRCULAR_FUND_FLOW" in detail.data
    assert b"Activity-chain verification passed" in detail.data
    assert b"not calibrated fraud probabilities" in detail.data

    sessions = app.extensions["fraudlens_session_factory"]
    with sessions() as session:
        investigation = session.scalar(
            select(FinancialInvestigation).where(
                FinancialInvestigation.title == "Circular flow review"
            )
        )
        finding = session.scalar(
            select(FinancialInvestigationFinding).where(
                FinancialInvestigationFinding.investigation_id == investigation.id,
                FinancialInvestigationFinding.code == "SHORT_CIRCULAR_FUND_FLOW",
            )
        )
        investigation_id = investigation.id
        finding_id = finding.id
    denied_final = client.post(
        f"/intelligence/{investigation_id}/findings/{finding_id}/review",
        data={
            "status": "SUPPORTED_PATTERN",
            "rationale": "This is a test rationale with enough characters.",
        },
    )
    assert denied_final.status_code == 302

    review = client.post(
        f"/intelligence/{investigation_id}/findings/{finding_id}/review",
        data={
            "status": "IN_REVIEW",
            "rationale": "Check the source records and validate the chronology.",
        },
    )
    assert review.status_code == 302
    detail = client.get(detail_path)
    assert b"IN REVIEW" in detail.data
    assert b"FINDING_DISPOSITION_CHANGED" in detail.data
    assert b"Activity-chain verification passed" in detail.data

    from fraudlens.security import create_local_user

    create_local_user(
        sessions,
        username="senior-reviewer",
        password="senior-reviewer-passphrase-123",
        role="senior_investigator",
    )
    client.post("/logout")
    assert client.post(
        "/login",
        data={"username": "senior-reviewer", "password": "senior-reviewer-passphrase-123"},
    ).status_code == 302
    final_review = client.post(
        f"/intelligence/{investigation_id}/findings/{finding_id}/review",
        data={
            "status": "SUPPORTED_PATTERN",
            "rationale": "The supplied transaction references corroborate this specific flow pattern.",
        },
    )
    assert final_review.status_code == 302
    detail = client.get(detail_path)
    assert b"SUPPORTED PATTERN" in detail.data
    assert b"Activity-chain verification passed" in detail.data

    downgrade = client.post(
        f"/intelligence/{investigation_id}/findings/{finding_id}/review",
        data={
            "status": "IN_REVIEW",
            "rationale": "Attempted downgrade after senior final disposition.",
        },
    )
    assert downgrade.status_code == 302
    detail = client.get(detail_path)
    assert b"SUPPORTED PATTERN" in detail.data
