"""Signed model artifact registration, four-eyes approval and audited deployment."""

from __future__ import annotations

import hashlib
import json
import math
import os
import shutil
import tempfile
from datetime import UTC, datetime, timedelta
from pathlib import Path, PurePosixPath

from sqlalchemy import func, select

from fraudlens.scoring import load_bundle
from fraudlens.storage import (
    ModelDeployment,
    ModelGovernanceChainHead,
    ModelGovernanceEvent,
    ModelShadowAssignment,
    ModelVersion,
    User,
)

ZERO_HASH = "0" * 64
ALLOWED_ENVIRONMENTS = {"development", "testing", "production"}


class ModelRegistryError(ValueError):
    """A signed model artifact or requested governance transition is invalid."""


class ModelRegistryPermissionError(PermissionError):
    """The authenticated operator is not allowed to perform this transition."""


class ModelRegistryNotFoundError(LookupError):
    """The requested model version or deployment does not exist."""


class ModelRegistryConflictError(RuntimeError):
    """The requested transition conflicts with current model governance state."""


def _reason(value: str) -> str:
    if not isinstance(value, str):
        raise ModelRegistryError("A governance rationale is required.")
    clean = " ".join(value.split())
    if not 10 <= len(clean) <= 500:
        raise ModelRegistryError("Governance rationale must contain 10-500 characters.")
    return clean


def _actor(session, actor_user_id: int, allowed_roles: set[str]) -> User:
    actor = session.get(User, actor_user_id)
    if actor is None or not actor.active or actor.tenant_id is None:
        raise ModelRegistryPermissionError("An active, pre-provisioned operator account is required.")
    if actor.role not in allowed_roles:
        raise ModelRegistryPermissionError("Your FraudLens role is not permitted to perform this action.")
    return actor


def _utc(value: datetime) -> str:
    normalized = value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)
    return normalized.isoformat()


def _event_digest(event: ModelGovernanceEvent) -> str:
    payload = {
        "id": event.id,
        "action": event.action,
        "model_version_id": event.model_version_id,
        "actor_user_id": event.actor_user_id,
        "environment": event.environment,
        "previous_model_version_id": event.previous_model_version_id,
        "new_model_version_id": event.new_model_version_id,
        "rationale": event.rationale,
        "created_at": _utc(event.created_at),
        "previous_hash": event.previous_hash,
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def _append_event(
    session,
    *,
    action: str,
    model_version_id: str,
    actor_user_id: int,
    rationale: str,
    environment: str | None = None,
    previous_model_version_id: str | None = None,
    new_model_version_id: str | None = None,
) -> ModelGovernanceEvent:
    head = session.get(ModelGovernanceChainHead, 1, with_for_update=True)
    if head is None:
        head = ModelGovernanceChainHead(id=1, event_hash=ZERO_HASH)
        session.add(head)
        session.flush()
    next_id = (session.scalar(select(func.max(ModelGovernanceEvent.id))) or 0) + 1
    event = ModelGovernanceEvent(
        id=next_id,
        action=action,
        model_version_id=model_version_id,
        actor_user_id=actor_user_id,
        environment=environment,
        previous_model_version_id=previous_model_version_id,
        new_model_version_id=new_model_version_id,
        rationale=rationale,
        created_at=datetime.now(UTC),
        previous_hash=head.event_hash,
        event_hash="",
    )
    event.event_hash = _event_digest(event)
    session.add(event)
    session.flush()
    head.event_hash = event.event_hash
    session.flush()
    return event


def verify_model_governance_chain(session_factory) -> dict:
    with session_factory() as session:
        events = session.scalars(
            select(ModelGovernanceEvent).order_by(ModelGovernanceEvent.id.asc())
        ).all()
        head = session.get(ModelGovernanceChainHead, 1)
        previous = ZERO_HASH
        for event in events:
            if event.previous_hash != previous or event.event_hash != _event_digest(event):
                return {
                    "valid": False,
                    "events_verified": 0,
                    "last_verified_event_id": None,
                }
            previous = event.event_hash
        stored_head = head.event_hash if head is not None else ZERO_HASH
        return {
            "valid": stored_head == previous,
            "events_verified": len(events) if stored_head == previous else 0,
            "last_verified_event_id": events[-1].id if events and stored_head == previous else None,
        }


def _model_metrics(bundle: dict) -> dict:
    output = {}
    for name, values in (bundle.get("test_metrics") or {}).items():
        if not isinstance(values, dict):
            continue
        selected = {}
        for key in (
            "average_precision",
            "roc_auc",
            "brier_score",
            "log_loss",
            "expected_calibration_error",
            "precision",
            "recall",
            "f1",
            "threshold",
            "estimated_operating_cost",
        ):
            value = values.get(key)
            if isinstance(value, bool):
                continue
            if isinstance(value, (int, float)):
                if math.isfinite(float(value)):
                    selected[key] = float(value)
        output[str(name)[:80]] = selected
    return output



PROMOTION_EVIDENCE_TTL = timedelta(days=14)
PROMOTION_MINIMUM_LABELS = 500
PROMOTION_MINIMUM_CLASS_COUNT = 25
PROMOTION_MINIMUM_PAIRED_COVERAGE = 0.95
PROMOTION_MINIMUM_AP_DELTA = -0.01
PROMOTION_MAXIMUM_BRIER_DELTA = 0.005


def _evidence_payload(event: ModelGovernanceEvent) -> dict | None:
    if event.action != "EVIDENCE_RECORDED":
        return None
    try:
        payload = json.loads(event.rationale)
    except (TypeError, json.JSONDecodeError):
        return None
    return payload if isinstance(payload, dict) else None


def _evidence_is_eligible(
    event: ModelGovernanceEvent,
    *,
    model_version: str,
    champion_version: str,
    environment: str,
    promoter_user_id: int,
    now: datetime,
) -> bool:
    payload = _evidence_payload(event)
    if (
        payload is None
        or event.model_version_id != model_version
        or event.previous_model_version_id != champion_version
        or event.environment != environment
        or event.actor_user_id == promoter_user_id
        or payload.get("gate") != "ELIGIBLE_FOR_HUMAN_REVIEW"
        or payload.get("calibrated") is not True
    ):
        return False
    try:
        evaluated_at = datetime.fromisoformat(payload["evaluated_at"])
        expires_at = datetime.fromisoformat(payload["expires_at"])
        labeled = int(payload["labeled_count"])
        positives = int(payload["positive_count"])
        negatives = int(payload["negative_count"])
        coverage = float(payload["paired_coverage"])
        ap_delta = float(payload["average_precision_delta"])
        brier_delta = float(payload["brier_score_delta"])
        cohort_hash = payload["cohort_sha256"]
        report_hash = payload["report_sha256"]
    except (KeyError, TypeError, ValueError, OverflowError):
        return False
    if evaluated_at.tzinfo is None:
        evaluated_at = evaluated_at.replace(tzinfo=UTC)
    if expires_at.tzinfo is None:
        expires_at = expires_at.replace(tzinfo=UTC)
    event_created = event.created_at
    if event_created.tzinfo is None:
        event_created = event_created.replace(tzinfo=UTC)
    return (
        now - PROMOTION_EVIDENCE_TTL <= evaluated_at <= now + timedelta(minutes=1)
        and evaluated_at <= expires_at <= evaluated_at + PROMOTION_EVIDENCE_TTL
        and expires_at > now
        and event_created >= now - PROMOTION_EVIDENCE_TTL
        and labeled >= PROMOTION_MINIMUM_LABELS
        and positives >= PROMOTION_MINIMUM_CLASS_COUNT
        and negatives >= PROMOTION_MINIMUM_CLASS_COUNT
        and math.isfinite(coverage)
        and coverage >= PROMOTION_MINIMUM_PAIRED_COVERAGE
        and math.isfinite(ap_delta)
        and ap_delta >= PROMOTION_MINIMUM_AP_DELTA
        and math.isfinite(brier_delta)
        and brier_delta <= PROMOTION_MAXIMUM_BRIER_DELTA
        and isinstance(cohort_hash, str)
        and len(cohort_hash) == 64
        and isinstance(report_hash, str)
        and len(report_hash) == 64
    )


def _require_bootstrap_metrics(row: ModelVersion) -> None:
    metrics = (row.test_metrics or {}).get(row.champion_model, {})
    if not isinstance(metrics, dict):
        raise ModelRegistryConflictError(
            "The initial champion requires signed held-out AP, ROC-AUC, Brier and log-loss metrics."
        )
    try:
        average_precision = float(metrics["average_precision"])
        roc_auc = float(metrics["roc_auc"])
        brier_score = float(metrics["brier_score"])
        log_loss = float(metrics["log_loss"])
    except (KeyError, TypeError, ValueError, OverflowError) as exc:
        raise ModelRegistryConflictError(
            "The initial champion requires signed held-out AP, ROC-AUC, Brier and log-loss metrics."
        ) from exc
    if (
        not all(math.isfinite(value) for value in (average_precision, roc_auc, brier_score, log_loss))
        or not 0.0 <= average_precision <= 1.0
        or not 0.0 <= roc_auc <= 1.0
        or not 0.0 <= brier_score <= 1.0
        or log_loss < 0.0
    ):
        raise ModelRegistryConflictError("The initial champion's signed held-out metrics are invalid.")


def record_model_promotion_evidence(
    session_factory,
    model_version: str,
    *,
    environment: str,
    actor_user_id: int,
    rationale: str,
    window_days: int = 90,
    maturation_hours: int = 24,
) -> dict:
    """Persist a server-computed, tenant-scoped shadow evaluation in the hash-chained audit log."""
    clean_reason = _reason(rationale)
    if environment not in ALLOWED_ENVIRONMENTS:
        raise ModelRegistryError("Unsupported deployment environment.")
    if not 1 <= window_days <= 365 or not 0 <= maturation_hours <= 720:
        raise ModelRegistryError("Invalid delayed-label evaluation window.")

    with session_factory() as session:
        actor = _actor(session, actor_user_id, {"platform_ml_engineer"})
        version = session.get(ModelVersion, model_version)
        deployment = session.get(ModelDeployment, environment)
        assignment = session.get(ModelShadowAssignment, (environment, model_version))
        if version is None:
            raise ModelRegistryNotFoundError("Model version was not found.")
        if version.status != "APPROVED":
            raise ModelRegistryConflictError("Only approved model versions can produce promotion evidence.")
        if deployment is None or not deployment.active_model_version_id:
            raise ModelRegistryConflictError("A deployed champion is required before shadow evidence can be recorded.")
        champion_version = deployment.active_model_version_id
        if champion_version == model_version:
            raise ModelRegistryConflictError("The active champion cannot be evaluated as its own challenger.")
        if assignment is None or not assignment.active:
            raise ModelRegistryConflictError("The candidate must be actively shadow assigned before evaluation.")
        if not verify_model_governance_chain(session_factory)["valid"]:
            raise ModelRegistryConflictError("The model governance event chain is invalid; evidence capture is blocked.")
        tenant_id = actor.tenant_id

    from fraudlens.model_monitoring import evaluate_delayed_label_performance

    report = evaluate_delayed_label_performance(
        session_factory,
        tenant_id=tenant_id,
        environment=environment,
        window_days=window_days,
        maturation_hours=maturation_hours,
        minimum_labeled_events=PROMOTION_MINIMUM_LABELS,
    )
    if report.get("status") != "OK" or report.get("cohort_truncated"):
        raise ModelRegistryConflictError("A complete matured-label evaluation cohort is required for promotion evidence.")
    if report.get("champion", {}).get("model_version") != champion_version:
        raise ModelRegistryConflictError("The active champion changed during evaluation; rerun the comparison.")
    challenger = next(
        (item for item in report.get("challengers", []) if item.get("model_version") == model_version),
        None,
    )
    comparison = (challenger or {}).get("pairwise_comparison") or {}
    candidate_metrics = comparison.get("challenger") or {}
    champion_metrics = comparison.get("champion") or {}
    if (
        challenger is None
        or challenger.get("promotion_gate") != "ELIGIBLE_FOR_HUMAN_REVIEW"
        or not candidate_metrics.get("calibration_metrics_available")
        or not champion_metrics.get("calibration_metrics_available")
    ):
        gate = challenger.get("promotion_gate", "NO_MATCHING_SHADOW_MODEL") if challenger else "NO_MATCHING_SHADOW_MODEL"
        raise ModelRegistryConflictError(
            f"Promotion evidence was not recorded because the evaluation gate is {gate}. "
            "Inspect GET /api/models/evaluation for the cohort diagnostics."
        )

    try:
        labeled = int(candidate_metrics["labeled_count"])
        positives = int(candidate_metrics["positive_count"])
        negatives = int(candidate_metrics["negative_count"])
        coverage = float(comparison["paired_coverage"])
        ap_delta = float(comparison["average_precision_delta"])
        brier_delta = float(comparison["brier_score_delta"])
        cohort_hash = str(comparison["cohort_sha256"])
        evaluated_at = datetime.fromisoformat(report["evaluated_at"])
    except (KeyError, TypeError, ValueError, OverflowError) as exc:
        raise ModelRegistryConflictError("The evaluation report is missing required promotion evidence.") from exc
    if evaluated_at.tzinfo is None:
        evaluated_at = evaluated_at.replace(tzinfo=UTC)
    now = datetime.now(UTC)
    expires_at = evaluated_at + PROMOTION_EVIDENCE_TTL
    if (
        labeled < PROMOTION_MINIMUM_LABELS
        or positives < PROMOTION_MINIMUM_CLASS_COUNT
        or negatives < PROMOTION_MINIMUM_CLASS_COUNT
        or coverage < PROMOTION_MINIMUM_PAIRED_COVERAGE
        or ap_delta < PROMOTION_MINIMUM_AP_DELTA
        or brier_delta > PROMOTION_MAXIMUM_BRIER_DELTA
        or not math.isfinite(coverage)
        or not math.isfinite(ap_delta)
        or not math.isfinite(brier_delta)
        or len(cohort_hash) != 64
        or evaluated_at > now + timedelta(minutes=1)
        or expires_at <= now
    ):
        raise ModelRegistryConflictError("The current shadow evaluation does not satisfy the immutable promotion policy.")

    report_bytes = json.dumps(report, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")
    payload = {
        "gate": "ELIGIBLE_FOR_HUMAN_REVIEW",
        "cohort_sha256": cohort_hash,
        "report_sha256": hashlib.sha256(report_bytes).hexdigest(),
        "labeled_count": labeled,
        "positive_count": positives,
        "negative_count": negatives,
        "paired_coverage": round(coverage, 8),
        "average_precision_delta": round(ap_delta, 8),
        "brier_score_delta": round(brier_delta, 8),
        "calibrated": True,
        "evaluated_at": evaluated_at.isoformat(),
        "expires_at": expires_at.isoformat(),
        "review_reason": clean_reason[:24],
    }
    evidence_text = json.dumps(payload, sort_keys=True, separators=(",", ":"), allow_nan=False)
    if len(evidence_text) > 500:
        raise ModelRegistryError("The promotion evidence snapshot exceeds the governance record size limit.")

    with session_factory() as session:
        actor = _actor(session, actor_user_id, {"platform_ml_engineer"})
        deployment = session.get(ModelDeployment, environment, with_for_update=True)
        assignment = session.get(ModelShadowAssignment, (environment, model_version), with_for_update=True)
        if (
            deployment is None
            or deployment.active_model_version_id != champion_version
            or assignment is None
            or not assignment.active
        ):
            raise ModelRegistryConflictError("Champion or shadow assignment changed during evaluation; evidence was discarded.")
        if not verify_model_governance_chain(session_factory)["valid"]:
            raise ModelRegistryConflictError("The model governance event chain is invalid; evidence capture is blocked.")
        prior_events = session.scalars(
            select(ModelGovernanceEvent).where(
                ModelGovernanceEvent.action == "EVIDENCE_RECORDED",
                ModelGovernanceEvent.model_version_id == model_version,
                ModelGovernanceEvent.environment == environment,
                ModelGovernanceEvent.previous_model_version_id == champion_version,
            )
        ).all()
        if any((_evidence_payload(item) or {}).get("cohort_sha256") == cohort_hash for item in prior_events):
            raise ModelRegistryConflictError("This exact shadow evaluation cohort has already been recorded.")
        event = _append_event(
            session,
            action="EVIDENCE_RECORDED",
            model_version_id=model_version,
            actor_user_id=actor.id,
            rationale=evidence_text,
            environment=environment,
            previous_model_version_id=champion_version,
        )
        session.commit()
    return {
        "evidence_event_id": event.id,
        "environment": environment,
        "model_version": model_version,
        "champion_model_version": champion_version,
        "gate": payload["gate"],
        "cohort_sha256": cohort_hash,
        "report_sha256": payload["report_sha256"],
        "labeled_count": labeled,
        "positive_count": positives,
        "negative_count": negatives,
        "paired_coverage": coverage,
        "average_precision_delta": ap_delta,
        "brier_score_delta": brier_delta,
        "expires_at": expires_at.isoformat(),
    }


def register_signed_model_bundle(
    session_factory,
    artifact_root: str | Path,
    *,
    bundle_bytes: bytes,
    manifest_bytes: bytes,
    public_key_file: str | Path,
    actor_user_id: int,
    rationale: str,
) -> dict:
    """Verify the signature before deserializing, then store an immutable content-addressed copy."""
    clean_reason = _reason(rationale)
    if not isinstance(bundle_bytes, bytes) or not bundle_bytes or len(bundle_bytes) > 25 * 1024 * 1024:
        raise ModelRegistryError("The model bundle must be between 1 byte and 25 MiB.")
    if not isinstance(manifest_bytes, bytes) or not manifest_bytes or len(manifest_bytes) > 16 * 1024:
        raise ModelRegistryError("The detached signature manifest is missing or oversized.")

    with session_factory() as session:
        _actor(session, actor_user_id, {"platform_ml_engineer"})
        if not verify_model_governance_chain(session_factory)["valid"]:
            raise ModelRegistryConflictError("The model governance event chain is invalid; registration is blocked.")

    root = Path(artifact_root).resolve()
    registry_root = root / "registry"
    registry_root.mkdir(parents=True, exist_ok=True)
    staging = Path(tempfile.mkdtemp(prefix=".model-stage-", dir=registry_root))
    try:
        staged_bundle = staging / "model_bundle.joblib"
        staged_manifest = Path(f"{staged_bundle}.manifest.json")
        staged_bundle.write_bytes(bundle_bytes)
        staged_manifest.write_bytes(manifest_bytes)

        # Signature verification is performed by load_bundle before joblib deserializes any bytes.
        bundle = load_bundle(
            staged_bundle,
            public_key_file=public_key_file,
            require_signature=True,
        )
        if not isinstance(bundle.get("training_manifest"), dict):
            raise ModelRegistryError("A reproducible training manifest is required for model registration.")
        feature_schema = bundle.get("feature_schema_version")
        champion = bundle.get("champion")
        if not isinstance(feature_schema, str) or not feature_schema or len(feature_schema) > 32:
            raise ModelRegistryError("The signed model bundle has an invalid feature schema version.")
        if not isinstance(champion, str) or not champion or len(champion) > 80:
            raise ModelRegistryError("The signed model bundle has an invalid champion model identifier.")

        artifact_sha = hashlib.sha256(bundle_bytes).hexdigest()
        manifest_sha = hashlib.sha256(manifest_bytes).hexdigest()
        version = artifact_sha
        relative_path = f"registry/{version}/model_bundle.joblib"
        target_dir = registry_root / version
        if target_dir.exists():
            raise ModelRegistryConflictError("This model artifact is already present in the registry.")
        try:
            os.replace(staging, target_dir)
        except OSError as exc:
            if not target_dir.exists():
                raise
            raise ModelRegistryConflictError(
                "A concurrent registration of this model artifact was detected."
            ) from exc

        training = bundle["training_manifest"]
        metrics = _model_metrics(bundle)
        dataset_sha = training.get("canonical_dataset_sha256") or bundle.get("dataset_sha256")
        training_run_id = training.get("training_run_id")
        with session_factory() as session:
            actor = _actor(session, actor_user_id, {"platform_ml_engineer"})
            if session.get(ModelVersion, version) is not None:
                raise ModelRegistryConflictError("This model artifact is already registered.")
            row = ModelVersion(
                model_version=version,
                artifact_sha256=artifact_sha,
                manifest_sha256=manifest_sha,
                artifact_relative_path=relative_path,
                artifact_size_bytes=len(bundle_bytes),
                training_run_id=str(training_run_id)[:64] if training_run_id else None,
                dataset_sha256=str(dataset_sha)[:64] if dataset_sha else None,
                feature_schema_version=feature_schema,
                champion_model=champion,
                test_metrics=metrics,
                status="CANDIDATE",
                registered_by_user_id=actor.id,
                registration_reason=clean_reason,
                created_at=datetime.now(UTC),
            )
            session.add(row)
            session.flush()
            _append_event(
                session,
                action="REGISTER",
                model_version_id=version,
                actor_user_id=actor.id,
                rationale=clean_reason,
            )
            session.commit()
        return describe_model_version(session_factory, version)
    finally:
        if staging.exists():
            shutil.rmtree(staging, ignore_errors=True)


def approve_model_version(
    session_factory,
    model_version: str,
    *,
    actor_user_id: int,
    rationale: str,
) -> dict:
    clean_reason = _reason(rationale)
    with session_factory() as session:
        actor = _actor(session, actor_user_id, {"platform_security_admin"})
        row = session.get(ModelVersion, model_version)
        if row is None:
            raise ModelRegistryNotFoundError("Model version was not found.")
        if row.status != "CANDIDATE":
            raise ModelRegistryConflictError("Only candidate model versions can be approved.")
        if row.registered_by_user_id == actor.id:
            raise ModelRegistryPermissionError("The registering ML engineer cannot approve their own model.")
        if not verify_model_governance_chain(session_factory)["valid"]:
            raise ModelRegistryConflictError("The model governance event chain is invalid; approval is blocked.")
        _append_event(
            session,
            action="APPROVE",
            model_version_id=model_version,
            actor_user_id=actor.id,
            rationale=clean_reason,
        )
        row.status = "APPROVED"
        row.approved_by_user_id = actor.id
        row.approved_at = datetime.now(UTC)
        session.commit()
    return describe_model_version(session_factory, model_version)


def reject_model_version(
    session_factory,
    model_version: str,
    *,
    actor_user_id: int,
    rationale: str,
) -> dict:
    clean_reason = _reason(rationale)
    with session_factory() as session:
        actor = _actor(session, actor_user_id, {"platform_security_admin"})
        row = session.get(ModelVersion, model_version)
        if row is None:
            raise ModelRegistryNotFoundError("Model version was not found.")
        if row.status != "CANDIDATE":
            raise ModelRegistryConflictError("Only candidate model versions can be rejected.")
        if row.registered_by_user_id == actor.id:
            raise ModelRegistryPermissionError("The registering ML engineer cannot reject their own model.")
        if not verify_model_governance_chain(session_factory)["valid"]:
            raise ModelRegistryConflictError("The model governance event chain is invalid; rejection is blocked.")
        _append_event(
            session,
            action="REJECT",
            model_version_id=model_version,
            actor_user_id=actor.id,
            rationale=clean_reason,
        )
        row.status = "REJECTED"
        session.commit()
    return describe_model_version(session_factory, model_version)


def deploy_approved_model(
    session_factory,
    model_version: str,
    *,
    environment: str,
    actor_user_id: int,
    rationale: str,
    action: str = "PROMOTE",
) -> dict:
    clean_reason = _reason(rationale)
    if environment not in ALLOWED_ENVIRONMENTS:
        raise ModelRegistryError("Unsupported deployment environment.")
    if action not in {"PROMOTE", "ROLLBACK"}:
        raise ModelRegistryError("Unsupported model deployment action.")

    with session_factory() as session:
        actor = _actor(session, actor_user_id, {"platform_security_admin"})
        row = session.get(ModelVersion, model_version)
        if row is None:
            raise ModelRegistryNotFoundError("Model version was not found.")
        if row.status != "APPROVED":
            raise ModelRegistryConflictError("Only an approved model version can be deployed.")
        if not verify_model_governance_chain(session_factory)["valid"]:
            raise ModelRegistryConflictError("The model governance event chain is invalid; deployment is blocked.")

        deployment = session.get(ModelDeployment, environment, with_for_update=True)
        previous = deployment.active_model_version_id if deployment is not None else None
        if previous == model_version:
            raise ModelRegistryConflictError("This model version is already active in the target environment.")

        governance_action = action
        governance_rationale = clean_reason
        evidence_event_id = None
        if action == "PROMOTE" and previous is None:
            _require_bootstrap_metrics(row)
            governance_action = "BOOTSTRAP"
        elif action == "PROMOTE":
            shadow_assignment = session.get(
                ModelShadowAssignment,
                (environment, model_version),
                with_for_update=True,
            )
            if shadow_assignment is None or not shadow_assignment.active:
                raise ModelRegistryConflictError("A candidate must complete an active shadow evaluation before promotion.")
            evidence_events = session.scalars(
                select(ModelGovernanceEvent)
                .where(
                    ModelGovernanceEvent.action == "EVIDENCE_RECORDED",
                    ModelGovernanceEvent.model_version_id == model_version,
                    ModelGovernanceEvent.environment == environment,
                    ModelGovernanceEvent.previous_model_version_id == previous,
                )
                .order_by(ModelGovernanceEvent.id.desc())
                .limit(50)
            ).all()
            now = datetime.now(UTC)
            evidence_event = next(
                (
                    item for item in evidence_events
                    if _evidence_is_eligible(
                        item,
                        model_version=model_version,
                        champion_version=previous,
                        environment=environment,
                        promoter_user_id=actor.id,
                        now=now,
                    )
                ),
                None,
            )
            if evidence_event is None:
                raise ModelRegistryConflictError(
                    "Promotion requires an unexpired, eligible shadow-evaluation record created by a different platform ML engineer."
                )
            evidence_event_id = evidence_event.id
            governance_rationale = f"[evidence:{evidence_event_id}] {clean_reason}"
            if len(governance_rationale) > 500:
                raise ModelRegistryError("The promotion rationale must be 450 characters or fewer.")

        if action == "ROLLBACK":
            if previous is None:
                raise ModelRegistryConflictError(
                    "Rollback requires a current deployment in the target environment."
                )
            previously_deployed = session.scalar(
                select(ModelGovernanceEvent.id).where(
                    ModelGovernanceEvent.new_model_version_id == model_version,
                    ModelGovernanceEvent.environment == environment,
                    ModelGovernanceEvent.action.in_(("BOOTSTRAP", "PROMOTE", "ROLLBACK")),
                ).limit(1)
            )
            if previously_deployed is None:
                raise ModelRegistryConflictError(
                    "Rollback target has no prior deployment history in the target environment."
                )

        shadow_assignment = session.get(
            ModelShadowAssignment,
            (environment, model_version),
            with_for_update=True,
        )
        if shadow_assignment is not None and shadow_assignment.active:
            _append_event(
                session,
                action="SHADOW_STOP",
                model_version_id=model_version,
                actor_user_id=actor.id,
                rationale="Shadow assignment ended because this model is becoming the active champion.",
                environment=environment,
            )
            shadow_assignment.active = False
            shadow_assignment.updated_by_user_id = actor.id
            shadow_assignment.updated_at = datetime.now(UTC)
        if deployment is None:
            deployment = ModelDeployment(environment=environment)
            session.add(deployment)
            session.flush()
        _append_event(
            session,
            action=governance_action,
            model_version_id=model_version,
            actor_user_id=actor.id,
            rationale=governance_rationale,
            environment=environment,
            previous_model_version_id=previous,
            new_model_version_id=model_version,
        )
        deployment.active_model_version_id = model_version
        deployment.updated_by_user_id = actor.id
        deployment.updated_at = datetime.now(UTC)
        session.commit()
    result = get_active_model_deployment(session_factory, environment)
    result["governance_action"] = governance_action
    result["promotion_evidence_event_id"] = evidence_event_id
    return result


def get_active_model_artifact(session_factory, environment: str) -> dict | None:
    with session_factory() as session:
        deployment = session.get(ModelDeployment, environment)
        if deployment is None or deployment.active_model_version_id is None:
            return None
        version = session.get(ModelVersion, deployment.active_model_version_id)
        if version is None or version.status != "APPROVED":
            raise ModelRegistryConflictError("The active model deployment does not reference an approved model.")
        return {
            "model_version": version.model_version,
            "artifact_relative_path": version.artifact_relative_path,
            "artifact_sha256": version.artifact_sha256,
        }


def get_active_model_deployment(session_factory, environment: str) -> dict:
    active = get_active_model_artifact(session_factory, environment)
    return {
        "environment": environment,
        **(active or {"model_version": None, "artifact_relative_path": None, "artifact_sha256": None}),
    }


def resolve_model_artifact_path(artifact_root: str | Path, relative_path: str) -> Path:
    if (
        not isinstance(relative_path, str)
        or not relative_path
        or "\\" in relative_path
    ):
        raise ModelRegistryError("The registered model artifact path is invalid.")
    relative = PurePosixPath(relative_path)
    if relative.is_absolute() or ".." in relative.parts:
        raise ModelRegistryError("The registered model artifact path is invalid.")
    root = Path(artifact_root).resolve()
    candidate = (root / Path(*relative.parts)).resolve()
    if candidate == root or root not in candidate.parents:
        raise ModelRegistryError("The registered model artifact path escapes the configured artifact directory.")
    return candidate


def describe_model_version(session_factory, model_version: str) -> dict:
    with session_factory() as session:
        row = session.get(ModelVersion, model_version)
        if row is None:
            raise ModelRegistryNotFoundError("Model version was not found.")
        return {
            "model_version": row.model_version,
            "artifact_sha256": row.artifact_sha256,
            "manifest_sha256": row.manifest_sha256,
            "artifact_relative_path": row.artifact_relative_path,
            "artifact_size_bytes": row.artifact_size_bytes,
            "training_run_id": row.training_run_id,
            "dataset_sha256": row.dataset_sha256,
            "feature_schema_version": row.feature_schema_version,
            "champion_model": row.champion_model,
            "test_metrics": row.test_metrics,
            "status": row.status,
            "registered_by_user_id": row.registered_by_user_id,
            "registration_reason": row.registration_reason,
            "approved_by_user_id": row.approved_by_user_id,
            "approved_at": row.approved_at.isoformat() if row.approved_at else None,
            "created_at": row.created_at.isoformat() if row.created_at else None,
        }


def list_model_versions(session_factory, *, limit: int = 50) -> list[dict]:
    if not 1 <= limit <= 200:
        raise ModelRegistryError("Model registry page size must be between 1 and 200.")
    with session_factory() as session:
        versions = session.scalars(
            select(ModelVersion).order_by(ModelVersion.created_at.desc()).limit(limit)
        ).all()
        return [
            {
                "model_version": row.model_version,
                "artifact_sha256": row.artifact_sha256,
                "feature_schema_version": row.feature_schema_version,
                "champion_model": row.champion_model,
                "status": row.status,
                "registered_by_user_id": row.registered_by_user_id,
                "approved_by_user_id": row.approved_by_user_id,
                "created_at": row.created_at.isoformat() if row.created_at else None,
                "test_metrics": row.test_metrics,
            }
            for row in versions
        ]


def list_governance_events(session_factory, *, limit: int = 100) -> list[dict]:
    if not 1 <= limit <= 500:
        raise ModelRegistryError("Governance history page size must be between 1 and 500.")
    with session_factory() as session:
        events = session.scalars(
            select(ModelGovernanceEvent).order_by(ModelGovernanceEvent.id.desc()).limit(limit)
        ).all()
        return [
            {
                "id": event.id,
                "action": event.action,
                "model_version": event.model_version_id,
                "actor_user_id": event.actor_user_id,
                "environment": event.environment,
                "previous_model_version": event.previous_model_version_id,
                "new_model_version": event.new_model_version_id,
                "rationale": (
                    "Promotion eligibility evidence snapshot recorded."
                    if event.action == "EVIDENCE_RECORDED"
                    else event.rationale.split("] ", 1)[1]
                    if event.action == "PROMOTE" and event.rationale.startswith("[evidence:") and "] " in event.rationale
                    else event.rationale
                ),
                "promotion_evidence": _evidence_payload(event) if event.action == "EVIDENCE_RECORDED" else None,
                "promotion_evidence_event_id": (
                    int(event.rationale[10:event.rationale.index("]")])
                    if event.action == "PROMOTE" and event.rationale.startswith("[evidence:") and "] " in event.rationale
                    else None
                ),
                "created_at": event.created_at.isoformat(),
                "previous_hash": event.previous_hash,
                "event_hash": event.event_hash,
            }
            for event in events
        ]


def list_active_model_shadows(
    session_factory,
    environment: str,
    *,
    limit: int = 3,
) -> list[dict]:
    if environment not in ALLOWED_ENVIRONMENTS or not 1 <= limit <= 5:
        raise ModelRegistryError("Invalid shadow deployment query.")
    with session_factory() as session:
        active_id = session.scalar(
            select(ModelDeployment.active_model_version_id).where(
                ModelDeployment.environment == environment
            )
        )
        rows = session.execute(
            select(ModelShadowAssignment, ModelVersion)
            .join(ModelVersion, ModelVersion.model_version == ModelShadowAssignment.model_version_id)
            .where(
                ModelShadowAssignment.environment == environment,
                ModelShadowAssignment.active.is_(True),
                ModelVersion.status == "APPROVED",
                ModelShadowAssignment.model_version_id != (active_id or ""),
            )
            .order_by(ModelShadowAssignment.updated_at.asc())
            .limit(limit)
        ).all()
        return [
            {
                "environment": assignment.environment,
                "model_version": version.model_version,
                "artifact_relative_path": version.artifact_relative_path,
                "artifact_sha256": version.artifact_sha256,
                "manifest_sha256": version.manifest_sha256,
                "feature_schema_version": version.feature_schema_version,
                "champion_model": version.champion_model,
            }
            for assignment, version in rows
        ]


def start_model_shadow(
    session_factory,
    model_version: str,
    *,
    environment: str,
    actor_user_id: int,
    rationale: str,
    max_active: int = 3,
) -> dict:
    clean_reason = _reason(rationale)
    if environment not in ALLOWED_ENVIRONMENTS:
        raise ModelRegistryError("Unsupported deployment environment.")
    if not 1 <= max_active <= 5:
        raise ModelRegistryError("The active shadow model limit must be between 1 and 5.")
    with session_factory() as session:
        actor = _actor(session, actor_user_id, {"platform_security_admin"})
        version = session.get(ModelVersion, model_version)
        if version is None:
            raise ModelRegistryNotFoundError("Model version was not found.")
        if version.status != "APPROVED":
            raise ModelRegistryConflictError("Only approved model versions can be shadow evaluated.")
        deployment = session.get(ModelDeployment, environment)
        if deployment is not None and deployment.active_model_version_id == model_version:
            raise ModelRegistryConflictError("The active champion cannot also be a shadow model.")
        assignment = session.get(ModelShadowAssignment, (environment, model_version))
        if assignment is not None and assignment.active:
            raise ModelRegistryConflictError("This model version is already shadow assigned.")
        active_count = session.scalar(
            select(func.count(ModelShadowAssignment.model_version_id)).where(
                ModelShadowAssignment.environment == environment,
                ModelShadowAssignment.active.is_(True),
            )
        ) or 0
        if active_count >= max_active:
            raise ModelRegistryConflictError("The active shadow model limit has been reached.")
        if not verify_model_governance_chain(session_factory)["valid"]:
            raise ModelRegistryConflictError("The model governance event chain is invalid; shadowing is blocked.")
        _append_event(
            session,
            action="SHADOW_START",
            model_version_id=model_version,
            actor_user_id=actor.id,
            rationale=clean_reason,
            environment=environment,
        )
        if assignment is None:
            assignment = ModelShadowAssignment(
                environment=environment,
                model_version_id=model_version,
                active=True,
                updated_by_user_id=actor.id,
                updated_at=datetime.now(UTC),
            )
            session.add(assignment)
        else:
            assignment.active = True
            assignment.updated_by_user_id = actor.id
            assignment.updated_at = datetime.now(UTC)
        session.commit()
    return {"environment": environment, "model_version": model_version, "active": True}


def stop_model_shadow(
    session_factory,
    model_version: str,
    *,
    environment: str,
    actor_user_id: int,
    rationale: str,
) -> dict:
    clean_reason = _reason(rationale)
    if environment not in ALLOWED_ENVIRONMENTS:
        raise ModelRegistryError("Unsupported deployment environment.")
    with session_factory() as session:
        actor = _actor(session, actor_user_id, {"platform_security_admin"})
        assignment = session.get(
            ModelShadowAssignment,
            (environment, model_version),
            with_for_update=True,
        )
        if assignment is None or not assignment.active:
            raise ModelRegistryNotFoundError("An active shadow assignment was not found.")
        if not verify_model_governance_chain(session_factory)["valid"]:
            raise ModelRegistryConflictError("The model governance event chain is invalid; shadowing is blocked.")
        _append_event(
            session,
            action="SHADOW_STOP",
            model_version_id=model_version,
            actor_user_id=actor.id,
            rationale=clean_reason,
            environment=environment,
        )
        assignment.active = False
        assignment.updated_by_user_id = actor.id
        assignment.updated_at = datetime.now(UTC)
        session.commit()
    return {"environment": environment, "model_version": model_version, "active": False}

