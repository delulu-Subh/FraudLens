from __future__ import annotations

import io
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

import joblib
import numpy as np
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError

from fraudlens.artifact_security import sign_model_artifact
from fraudlens.config import Settings
from fraudlens.model_registry import (
    ModelRegistryConflictError,
    ModelRegistryError,
    ModelRegistryPermissionError,
    _append_event,
    approve_model_version,
    deploy_approved_model,
    get_active_model_artifact,
    register_signed_model_bundle,
    resolve_model_artifact_path,
    start_model_shadow,
    verify_model_governance_chain,
)
from fraudlens.security import create_local_user
from fraudlens.storage import ModelDeployment, ModelGovernanceEvent, ModelVersion, init_database


class RegistryProbabilityModel:
    def __init__(self, offset: float = 0.0):
        self.offset = offset

    def predict_proba(self, frame):
        probability = np.clip(frame["Amount"].to_numpy(dtype=float) / 100.0 + self.offset, 0, 1)
        return np.column_stack([1 - probability, probability])


def keypair(directory: Path):
    private = Ed25519PrivateKey.generate()
    private_path = directory / "model-signing-private.pem"
    public_path = directory / "model-signing-public.pem"
    private_path.write_bytes(
        private.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )
    public_path.write_bytes(
        private.public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    )
    return private_path, public_path


def signed_bundle(directory: Path, private_key: Path, *, offset: float = 0.0):
    path = directory / "model_bundle.joblib"
    bundle = {
        "format_version": 1,
        "champion": "baseline",
        "models": {"baseline": RegistryProbabilityModel(offset)},
        "feature_columns": ["Amount"],
        "feature_schema_version": "tx-v1",
        "target_column": "Class",
        "thresholds": {"baseline": 0.5},
        "validation_scores": {"baseline": np.array([0.1, 0.3, 0.6, 0.8])},
        "validation_quantiles": {"baseline": [0.3, 0.6, 0.8]},
        "calibrators": {},
        "training_manifest": {
            "training_run_id": f"run-{offset}",
            "canonical_dataset_sha256": "a" * 64,
        },
        "test_metrics": {
            "baseline": {
                "average_precision": 0.42,
                "roc_auc": 0.91,
                "brier_score": 0.08,
                "log_loss": 0.31,
                "threshold": 0.5,
            }
        },
    }
    joblib.dump(bundle, path)
    manifest = sign_model_artifact(path, private_key)
    return path.read_bytes(), manifest.read_bytes()


def database(tmp_path: Path):
    sessions = init_database(f"sqlite:///{tmp_path / 'registry.sqlite'}")
    create_local_user(
        sessions,
        username="registry-engineer",
        password="registry-engineer-strong-password",
        role="platform_ml_engineer",
    )
    create_local_user(
        sessions,
        username="registry-admin",
        password="registry-admin-strong-password",
        role="platform_security_admin",
    )
    create_local_user(
        sessions,
        username="tenant-security-admin",
        password="tenant-security-admin-strong-password",
        role="security_admin",
    )
    with sessions() as session:
        from fraudlens.storage import User

        engineer = session.scalar(select(User).where(User.username == "registry-engineer"))
        admin = session.scalar(select(User).where(User.username == "registry-admin"))
        tenant_admin = session.scalar(
            select(User).where(User.username == "tenant-security-admin")
        )
        return sessions, engineer.id, admin.id, tenant_admin.id


def register_candidate(tmp_path, sessions, engineer_id, public_key, private_key, offset=0.0):
    work = tmp_path / f"bundle-{offset}"
    work.mkdir()
    bundle, manifest = signed_bundle(work, private_key, offset=offset)
    return register_signed_model_bundle(
        sessions,
        tmp_path / "artifacts",
        bundle_bytes=bundle,
        manifest_bytes=manifest,
        public_key_file=public_key,
        actor_user_id=engineer_id,
        rationale="Register a reproducible signed candidate for independent review.",
    )


def test_registry_requires_signature_and_reproducible_training_manifest(tmp_path):
    sessions, engineer_id, _admin_id, _tenant_admin_id = database(tmp_path)
    private_key, public_key = keypair(tmp_path)
    bundle, manifest = signed_bundle(tmp_path, private_key)
    tampered = bundle + b"tampered"
    with pytest.raises(ValueError, match="signature verification failed"):
        register_signed_model_bundle(
            sessions,
            tmp_path / "artifacts",
            bundle_bytes=tampered,
            manifest_bytes=manifest,
            public_key_file=public_key,
            actor_user_id=engineer_id,
            rationale="Tampering must never be accepted as a valid registered artifact.",
        )


def test_model_registration_approval_promotion_and_rollback_are_audited(tmp_path):
    sessions, engineer_id, admin_id, tenant_admin_id = database(tmp_path)
    private_key, public_key = keypair(tmp_path)
    candidate_a = register_candidate(
        tmp_path, sessions, engineer_id, public_key, private_key, offset=0.0
    )
    candidate_b = register_candidate(
        tmp_path, sessions, engineer_id, public_key, private_key, offset=0.01
    )
    candidate_c = register_candidate(
        tmp_path, sessions, engineer_id, public_key, private_key, offset=0.02
    )
    assert candidate_a["status"] == candidate_b["status"] == candidate_c["status"] == "CANDIDATE"
    assert len(candidate_a["model_version"]) == 64
    assert candidate_a["artifact_relative_path"].startswith("registry/")

    with pytest.raises(PermissionError):
        approve_model_version(
            sessions,
            candidate_a["model_version"],
            actor_user_id=engineer_id,
            rationale="Self-approval must be rejected by the governance service.",
        )

    with pytest.raises(ModelRegistryPermissionError, match="not permitted"):
        approve_model_version(
            sessions,
            candidate_a["model_version"],
            actor_user_id=tenant_admin_id,
            rationale="Tenant security administrators cannot approve a shared platform model.",
        )

    approve_model_version(
        sessions,
        candidate_a["model_version"],
        actor_user_id=admin_id,
        rationale="Independent review approved this version against its evaluation report.",
    )
    approve_model_version(
        sessions,
        candidate_b["model_version"],
        actor_user_id=admin_id,
        rationale="Independent review approved the second candidate after reproducibility checks.",
    )
    approve_model_version(
        sessions,
        candidate_c["model_version"],
        actor_user_id=admin_id,
        rationale="Independent review approved a rollback negative-control candidate.",
    )
    deploy_approved_model(
        sessions,
        candidate_a["model_version"],
        environment="testing",
        actor_user_id=admin_id,
        rationale="Promote the first independently approved model to the testing environment.",
    )
    with pytest.raises(ModelRegistryConflictError, match="current deployment"):
        deploy_approved_model(
            sessions,
            candidate_a["model_version"],
            environment="development",
            actor_user_id=admin_id,
            rationale="Cross-environment rollback must not reuse another environment's history.",
            action="ROLLBACK",
        )
    start_model_shadow(
        sessions,
        candidate_b["model_version"],
        environment="testing",
        actor_user_id=admin_id,
        rationale="Start the approved candidate in shadow mode before any deployment decision.",
    )
    evaluated_at = datetime.now(UTC)
    evidence = {
        "gate": "ELIGIBLE_FOR_HUMAN_REVIEW",
        "cohort_sha256": "a" * 64,
        "report_sha256": "b" * 64,
        "labeled_count": 500,
        "positive_count": 50,
        "negative_count": 450,
        "paired_coverage": 1.0,
        "average_precision_delta": 0.02,
        "brier_score_delta": -0.001,
        "calibrated": True,
        "evaluated_at": evaluated_at.isoformat(),
        "expires_at": (evaluated_at + timedelta(days=14)).isoformat(),
    }
    with sessions() as session:
        _append_event(
            session,
            action="EVIDENCE_RECORDED",
            model_version_id=candidate_b["model_version"],
            actor_user_id=engineer_id,
            rationale=json.dumps(evidence, sort_keys=True, separators=(",", ":")),
            environment="testing",
            previous_model_version_id=candidate_a["model_version"],
        )
        session.commit()
    deploy_approved_model(
        sessions,
        candidate_b["model_version"],
        environment="testing",
        actor_user_id=admin_id,
        rationale="Promote the challenger after independent review of its immutable evidence record.",
    )
    with pytest.raises(ModelRegistryConflictError, match="Rollback target"):
        deploy_approved_model(
            sessions,
            candidate_c["model_version"],
            environment="testing",
            actor_user_id=admin_id,
            rationale="An approved version with no deployment history must not be used as rollback target.",
            action="ROLLBACK",
        )
    deploy_approved_model(
        sessions,
        candidate_a["model_version"],
        environment="testing",
        actor_user_id=admin_id,
        rationale="Rollback to the previously deployed approved version after regression detection.",
        action="ROLLBACK",
    )

    active = get_active_model_artifact(sessions, "testing")
    assert active["model_version"] == candidate_a["model_version"]
    path = resolve_model_artifact_path(tmp_path / "artifacts", active["artifact_relative_path"])
    assert path.is_file()
    assert path.with_name(path.name + ".manifest.json").is_file()
    integrity = verify_model_governance_chain(sessions)
    assert integrity["valid"] is True
    assert integrity["events_verified"] == 12


def test_model_governance_event_history_is_append_only(tmp_path):
    sessions, engineer_id, _admin_id, _tenant_admin_id = database(tmp_path)
    private_key, public_key = keypair(tmp_path)
    candidate = register_candidate(tmp_path, sessions, engineer_id, public_key, private_key)
    with sessions() as session:
        event = session.query(ModelGovernanceEvent).first()
        event.rationale = "tampered"
        with pytest.raises(IntegrityError):
            session.commit()
        session.rollback()
    assert candidate["status"] == "CANDIDATE"
    assert verify_model_governance_chain(sessions)["valid"] is True


def test_model_registry_rejects_paths_outside_artifact_root(tmp_path):
    with pytest.raises(ModelRegistryError, match="invalid|escapes"):
        resolve_model_artifact_path(tmp_path / "artifacts", "../outside/model_bundle.joblib")


def make_web_app(tmp_path: Path, public_key: Path):
    from fraudlens.web.app import create_app

    settings = Settings(
        data_dir=tmp_path / "data",
        artifact_dir=tmp_path / "artifacts",
        report_dir=tmp_path / "reports",
        model_bundle=tmp_path / "not-yet-installed.joblib",
        model_public_key_file=public_key,
        database_url=f"sqlite:///{tmp_path / 'web-registry.sqlite'}",
        secret_key="registry-testing-secret-only",
        environment="testing",
    )
    app = create_app(settings)
    app.config.update(TESTING=True, WTF_CSRF_ENABLED=False)
    create_local_user(
        app.extensions["fraudlens_session_factory"],
        username="web-registry-engineer",
        password="web-registry-engineer-password",
        role="platform_ml_engineer",
    )
    create_local_user(
        app.extensions["fraudlens_session_factory"],
        username="web-registry-admin",
        password="web-registry-admin-password",
        role="platform_security_admin",
    )
    return app


def _login(client, username, password):
    response = client.post("/login", data={"username": username, "password": password})
    assert response.status_code == 302


def test_registry_api_requires_independent_admin_approval_and_serves_promoted_bundle(tmp_path):
    private_key, public_key = keypair(tmp_path)
    app = make_web_app(tmp_path, public_key)
    create_local_user(
        app.extensions["fraudlens_session_factory"],
        username="tenant-security-admin",
        password="tenant-security-admin-strong-password",
        role="security_admin",
    )
    create_local_user(
        app.extensions["fraudlens_session_factory"],
        username="tenant-ml-engineer",
        password="tenant-ml-engineer-strong-password",
        role="ml_engineer",
    )
    work = tmp_path / "web-bundle"
    work.mkdir()
    bundle, manifest = signed_bundle(work, private_key, offset=0.02)
    client = app.test_client()

    _login(client, "web-registry-engineer", "web-registry-engineer-password")
    allowed_list = client.get("/api/models")
    assert allowed_list.status_code == 200
    tenant_engineer = app.test_client()
    _login(
        tenant_engineer,
        "tenant-ml-engineer",
        "tenant-ml-engineer-strong-password",
    )
    denied_registration = tenant_engineer.post(
        "/api/models/register",
        data={
            "rationale": "Tenant ML engineers cannot register a shared platform model.",
            "bundle": (io.BytesIO(bundle), "model_bundle.joblib"),
            "manifest": (io.BytesIO(manifest), "model_bundle.joblib.manifest.json"),
        },
        content_type="multipart/form-data",
    )
    assert denied_registration.status_code == 403
    denied_evidence = tenant_engineer.post(
        f"/api/models/{'0' * 64}/evaluation/evidence",
        json={"rationale": "Tenant ML engineers cannot record global model promotion evidence."},
    )
    assert denied_evidence.status_code == 403

    registered = client.post(
        "/api/models/register",
        data={
            "rationale": "Register this signed model bundle for independent security approval.",
            "bundle": (io.BytesIO(bundle), "model_bundle.joblib"),
            "manifest": (io.BytesIO(manifest), "model_bundle.joblib.manifest.json"),
        },
        content_type="multipart/form-data",
    )
    assert registered.status_code == 201
    model_version = registered.get_json()["model_version"]
    self_approval = client.post(
        f"/api/models/{model_version}/approve",
        json={"rationale": "The registering engineer cannot approve this model version."},
    )
    assert self_approval.status_code == 403

    tenant_admin = app.test_client()
    _login(
        tenant_admin,
        "tenant-security-admin",
        "tenant-security-admin-strong-password",
    )
    tenant_denied = tenant_admin.post(
        f"/api/models/{model_version}/approve",
        json={"rationale": "Tenant administrators cannot approve shared platform models."},
    )
    assert tenant_denied.status_code == 403

    admin = app.test_client()
    _login(admin, "web-registry-admin", "web-registry-admin-password")
    approval = admin.post(
        f"/api/models/{model_version}/approve",
        json={"rationale": "Independent administrator review approved this signed model."},
    )
    assert approval.status_code == 200
    missing_champion_evidence = client.post(
        f"/api/models/{model_version}/evaluation/evidence",
        json={"rationale": "A shadow evidence record requires an existing active champion."},
    )
    assert missing_champion_evidence.status_code == 409
    promotion = admin.post(
        f"/api/models/{model_version}/promote",
        json={"rationale": "Deploy the approved model after test environment verification."},
    )
    assert promotion.status_code == 200
    served = app.extensions["fraudlens_get_bundle"]()
    assert served["champion"] == "baseline"
    assert served["training_manifest"]["training_run_id"] == "run-0.02"

    listing = admin.get("/api/models")
    assert listing.status_code == 200
    payload = listing.get_json()
    assert payload["deployment"]["model_version"] == model_version
    assert payload["governance_chain"]["valid"] is True
    assert [item["action"] for item in payload["recent_events"]] == [
        "BOOTSTRAP", "APPROVE", "REGISTER"
    ]



def test_database_prevents_unlogged_model_state_and_deployment_changes(tmp_path):
    sessions, engineer_id, admin_id, _tenant_admin_id = database(tmp_path)
    private_key, public_key = keypair(tmp_path)
    candidate_a = register_candidate(
        tmp_path, sessions, engineer_id, public_key, private_key, offset=0.0
    )
    candidate_b = register_candidate(
        tmp_path, sessions, engineer_id, public_key, private_key, offset=0.01
    )

    with sessions() as session:
        model = session.get(ModelVersion, candidate_a["model_version"])
        model.status = "APPROVED"
        model.approved_by_user_id = admin_id
        from datetime import UTC, datetime

        model.approved_at = datetime.now(UTC)
        with pytest.raises(IntegrityError):
            session.commit()
        session.rollback()

    approve_model_version(
        sessions,
        candidate_a["model_version"],
        actor_user_id=admin_id,
        rationale="Approve this model with an auditable event before a valid promotion.",
    )
    deploy_approved_model(
        sessions,
        candidate_a["model_version"],
        environment="testing",
        actor_user_id=admin_id,
        rationale="Deploy the approved version through the audited service workflow.",
    )

    with sessions() as session:
        deployment = session.get(ModelDeployment, "testing")
        deployment.active_model_version_id = candidate_b["model_version"]
        with pytest.raises(IntegrityError):
            session.commit()
        session.rollback()

    with sessions() as session:
        model = session.get(ModelVersion, candidate_a["model_version"])
        model.artifact_sha256 = "f" * 64
        with pytest.raises(IntegrityError):
            session.commit()
        session.rollback()

    invalid_bootstrap = "9" * 64
    with sessions() as session:
        session.add(
            ModelVersion(
                model_version=invalid_bootstrap,
                artifact_sha256="8" * 64,
                manifest_sha256="7" * 64,
                artifact_relative_path=f"registry/{invalid_bootstrap}/model_bundle.joblib",
                artifact_size_bytes=1024,
                training_run_id="invalid-bootstrap-metrics",
                dataset_sha256="6" * 64,
                feature_schema_version="invalid-bootstrap-v1",
                champion_model="baseline",
                test_metrics={},
                status="CANDIDATE",
                registered_by_user_id=engineer_id,
                registration_reason="Negative control for missing signed held-out metrics.",
            )
        )
        session.commit()
    approve_model_version(
        sessions,
        invalid_bootstrap,
        actor_user_id=admin_id,
        rationale="Approval does not waive the signed held-out bootstrap metrics requirement.",
    )
    with sessions() as session:
        with pytest.raises(IntegrityError):
            _append_event(
                session,
                action="BOOTSTRAP",
                model_version_id=invalid_bootstrap,
                actor_user_id=admin_id,
                rationale="Direct SQL-style bootstrap attempt with no held-out metrics.",
                environment="development",
                previous_model_version_id=None,
                new_model_version_id=invalid_bootstrap,
            )
            session.commit()
        session.rollback()

    with sessions() as session:
        with pytest.raises(IntegrityError):
            _append_event(
                session,
                action="ROLLBACK",
                model_version_id=candidate_a["model_version"],
                actor_user_id=admin_id,
                rationale="Direct rollback without a current predecessor must be rejected.",
                environment="testing",
                previous_model_version_id=None,
                new_model_version_id=candidate_a["model_version"],
            )
            session.commit()
        session.rollback()

    assert verify_model_governance_chain(sessions)["valid"] is True
