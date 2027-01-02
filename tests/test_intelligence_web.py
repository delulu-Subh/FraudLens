from __future__ import annotations

from io import BytesIO
from pathlib import Path

import joblib
import numpy as np
import pytest

from fraudlens.config import Settings


class MinimalModel:
    def predict_proba(self, frame):
        score = np.full(len(frame), 0.1, dtype=float)
        return np.column_stack([1-score, score])

def make_app(tmp_path: Path):
    pytest.importorskip("flask")
    pytest.importorskip("flask_login")
    pytest.importorskip("flask_wtf")
    pytest.importorskip("flask_limiter")
    from fraudlens.security import create_local_user
    from fraudlens.storage import create_producer_credential
    from fraudlens.web.app import create_app
    bundle = tmp_path / "bundle.joblib"
    joblib.dump({
        "format_version":1,"champion":"baseline","models":{"baseline":MinimalModel()},
        "feature_columns":["Amount","Time"],"target_column":"Class",
        "thresholds":{"baseline":0.5},"validation_scores":{"baseline":np.array([0.1,0.2,0.3,0.5])},
        "validation_quantiles":{"baseline":[0.2,0.5,0.8]},"background_features":None,
        "feature_schema_version":"legacy-pca-v1",
    }, bundle)
    settings = Settings(data_dir=tmp_path/"data",artifact_dir=tmp_path/"artifacts",
        report_dir=tmp_path/"reports",model_bundle=bundle,
        database_url=f"sqlite:///{tmp_path/'fraudlens.sqlite'}",secret_key="test-secret-only",environment="testing")
    app = create_app(settings)
    app.config.update(TESTING=True,WTF_CSRF_ENABLED=False)
    sessions = app.extensions["fraudlens_session_factory"]
    create_local_user(sessions,username="analyst",password="test-passphrase-strong-123",role="fraud_analyst")
    create_producer_credential(sessions,tenant_slug="default",name="test producer")
    return app

def test_intelligence_workspace_requires_authenticated_analyst(tmp_path: Path):
    app = make_app(tmp_path)
    client = app.test_client()
    assert client.get("/intelligence").status_code == 302
    assert client.post("/login",data={"username":"analyst","password":"test-passphrase-strong-123"}).status_code == 302
    assert client.get("/intelligence").status_code == 200

def test_intelligence_workspace_runs_csv_investigation(tmp_path: Path):
    app = make_app(tmp_path)
    client = app.test_client()
    client.post("/login",data={"username":"analyst","password":"test-passphrase-strong-123"})
    csv = (b"transaction_id,event_time,source_account,destination_account,amount,currency\n"
           b"X-1,2026-10-01T00:00:00+00:00,A,B,100,INR\n"
           b"X-2,2026-10-01T01:00:00+00:00,B,C,100,INR\n"
           b"X-3,2026-10-01T02:00:00+00:00,C,A,100,INR\n")
    response = client.post("/intelligence",data={"file":(BytesIO(csv),"ledger.csv")},content_type="multipart/form-data")
    assert response.status_code == 200
    assert b"SHORT_CIRCULAR_FUND_FLOW" in response.data
    assert b"not calibrated fraud probabilities" in response.data
