from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError

from fraudlens.model_monitoring import (
    evaluate_delayed_label_performance,
    evaluate_matured_label_drift,
    get_matured_label_monitoring_run,
    list_matured_label_monitoring_alert_events,
    list_matured_label_monitoring_alerts,
    persist_matured_label_drift_run,
    transition_matured_label_monitoring_alert,
)
from fraudlens.model_registry import (
    ModelRegistryConflictError,
    approve_model_version,
    deploy_approved_model,
    record_model_promotion_evidence,
    start_model_shadow,
)
from fraudlens.security import create_local_user
from fraudlens.storage import (
    Case,
    ModelDeployment,
    ModelMonitoringAlert,
    ModelMonitoringAlertEvent,
    ModelMonitoringNotification,
    ModelMonitoringRun,
    ModelShadowAssignment,
    ModelShadowPrediction,
    ModelVersion,
    TransactionEvent,
    TransactionLabelEvent,
    User,
    append_transaction_label,
    init_database,
    record_realtime_transaction,
)


def _operator_ids(sessions):
    with sessions() as session:
        users = {
            row.username: row
            for row in session.scalars(
                select(User).where(
                    User.username.in_(
                        (
                            "monitor-engineer",
                            "monitor-platform-admin",
                            "monitor-reviewer",
                        )
                    )
                )
            ).all()
        }
        return {
            "engineer": users["monitor-engineer"].id,
            "admin": users["monitor-platform-admin"].id,
            "reviewer": users["monitor-reviewer"].id,
            "tenant": users["monitor-reviewer"].tenant_id,
        }


def _candidate(version: str, *, engineer_id: int, suffix: str) -> ModelVersion:
    return ModelVersion(
        model_version=version,
        artifact_sha256=version,
        manifest_sha256=(suffix * 64)[:64],
        artifact_relative_path=f"registry/{version}/model_bundle.joblib",
        artifact_size_bytes=1024,
        training_run_id=f"monitoring-{suffix}",
        dataset_sha256=(("d" if suffix == "a" else "e") * 64),
        feature_schema_version="monitoring-v1",
        champion_model="baseline",
        test_metrics={
            "baseline": {
                "average_precision": 0.6,
                "roc_auc": 0.8,
                "brier_score": 0.12,
                "log_loss": 0.38,
            }
        },
        status="CANDIDATE",
        registered_by_user_id=engineer_id,
        registration_reason="Test model registration for delayed outcome evaluation.",
        created_at=datetime.now(UTC),
    )


def _make_database(tmp_path: Path):
    sessions = init_database(f"sqlite:///{tmp_path / 'monitoring.sqlite'}")
    create_local_user(
        sessions,
        username="monitor-engineer",
        password="monitor-engineer-strong-password",
        role="platform_ml_engineer",
    )
    create_local_user(
        sessions,
        username="monitor-platform-admin",
        password="monitor-platform-admin-strong-password",
        role="platform_security_admin",
    )
    create_local_user(
        sessions,
        username="monitor-reviewer",
        password="monitor-reviewer-strong-password",
        role="senior_investigator",
    )
    ids = _operator_ids(sessions)
    champion = "a" * 64
    challenger = "b" * 64
    with sessions() as session:
        session.add_all(
            [
                _candidate(champion, engineer_id=ids["engineer"], suffix="a"),
                _candidate(challenger, engineer_id=ids["engineer"], suffix="b"),
            ]
        )
        session.commit()

    approve_model_version(
        sessions,
        champion,
        actor_user_id=ids["admin"],
        rationale="Approve the test champion for the delayed-label evaluation fixture.",
    )
    approve_model_version(
        sessions,
        challenger,
        actor_user_id=ids["admin"],
        rationale="Approve the challenger for a controlled shadow evaluation fixture.",
    )
    deploy_approved_model(
        sessions,
        champion,
        environment="testing",
        actor_user_id=ids["admin"],
        rationale="Promote the test champion before collecting shadow comparison data.",
    )
    start_model_shadow(
        sessions,
        challenger,
        environment="testing",
        actor_user_id=ids["admin"],
        rationale="Start controlled shadow evaluation for the approved challenger model.",
    )
    return sessions, ids, champion, challenger


def _insert_realtime_case(
    sessions,
    *,
    ids: dict,
    champion: str,
    challenger: str,
    index: int,
    label_code: str,
    created_at: datetime,
    shadow_score: float | None,
    champion_score: float | None = None,
    shadow_error: bool = False,
    correct_label: bool = False,
    payload: dict | None = None,
    schema_version: str = "monitoring-v1",
):
    tenant_id = ids["tenant"]
    event_payload = dict(payload) if payload is not None else {"Amount": 90.0}
    case = Case(
        transaction_ref=f"monitor-transaction-{index:03d}",
        tenant_id=tenant_id,
        model_name="baseline",
        model_score=0.9,
        risk_percentile=99.0,
        risk_tier="HIGH",
        status="FALSE_POSITIVE" if correct_label else label_code,
        payload=event_payload,
        created_at=created_at,
        updated_at=created_at,
    )
    with sessions() as session:
        session.add(case)
        session.flush()
        event = TransactionEvent(
            transaction_ref=f"monitor-transaction-{index:03d}",
            tenant_id=tenant_id,
            producer_id="f" * 16,
            event_time=created_at,
            schema_version=schema_version,
            model_name="baseline",
            model_score=(
                champion_score
                if champion_score is not None
                else (0.9 if label_code == "CONFIRMED_FRAUD" else 0.1)
            ),
            score_kind="calibrated_fraud_probability",
            decision_threshold=0.5,
            model_version_id=champion,
            risk_percentile=99.0,
            risk_tier="HIGH",
            source="monitoring-test",
            case_id=case.id,
            payload=event_payload,
            created_at=created_at,
        )
        session.add(event)
        session.flush()
        if correct_label:
            append_transaction_label(
                session,
                transaction_event_id=event.id,
                case_id=case.id,
                tenant_id=tenant_id,
                actor_user_id=ids["reviewer"],
                label_code="FALSE_POSITIVE",
                rationale="Initial review marked this event as a false positive.",
            )
            case.status = "CONFIRMED_FRAUD"
        append_transaction_label(
            session,
            transaction_event_id=event.id,
            case_id=case.id,
            tenant_id=tenant_id,
            actor_user_id=ids["reviewer"],
            label_code=label_code,
            rationale="Investigator adjudication backed by issuer case evidence.",
        )
        session.add(
            ModelShadowPrediction(
                transaction_event_id=event.id,
                tenant_id=tenant_id,
                model_version_id=challenger,
                prediction_status="ERROR" if shadow_error else "SCORED",
                model_score=shadow_score,
                score_kind="calibrated_fraud_probability",
                decision_threshold=0.5,
                risk_tier="HIGH" if shadow_score is not None and shadow_score >= 0.5 else "LOW",
                error_code="ValueError" if shadow_error else None,
                created_at=created_at,
            )
        )
        session.commit()
        return event.id, case.id


def test_delayed_label_report_uses_latest_revision_and_same_event_pairs(tmp_path):
    sessions, ids, champion, challenger = _make_database(tmp_path)
    now = datetime.now(UTC)
    cases = [
        ("CONFIRMED_FRAUD", 0.85, False, True),
        ("FALSE_POSITIVE", 0.15, False, False),
        ("CONFIRMED_FRAUD", 0.75, False, False),
        ("FALSE_POSITIVE", 0.20, False, False),
        ("CONFIRMED_FRAUD", None, True, False),
    ]
    event_ids = []
    for index, (label, shadow_score, shadow_error, corrected) in enumerate(cases, start=1):
        event_id, _case_id = _insert_realtime_case(
            sessions,
            ids=ids,
            champion=champion,
            challenger=challenger,
            index=index,
            label_code=label,
            created_at=now - timedelta(hours=48),
            shadow_score=shadow_score,
            shadow_error=shadow_error,
            correct_label=corrected,
        )
        event_ids.append(event_id)

    # This recent event is deliberately younger than the 24-hour maturation period.
    _insert_realtime_case(
        sessions,
        ids=ids,
        champion=champion,
        challenger=challenger,
        index=99,
        label_code="CONFIRMED_FRAUD",
        created_at=now - timedelta(hours=1),
        shadow_score=0.99,
    )

    report = evaluate_delayed_label_performance(
        sessions,
        tenant_id=ids["tenant"],
        environment="testing",
        window_days=30,
        maturation_hours=24,
        minimum_labeled_events=2,
    )

    assert report["status"] == "OK"
    assert report["cohort_event_count"] == 5
    assert report["champion"]["labeled_count"] == 5
    assert report["champion"]["pending_label_count"] == 0
    assert report["champion"]["metrics"]["positive_count"] == 3
    assert report["champion"]["metrics"]["negative_count"] == 2
    assert report["champion"]["metrics"]["calibration_metrics_available"] is True
    assert report["champion"]["metrics"]["label_delay_hours_p50"] >= 24

    challenger_report = report["challengers"][0]
    assert challenger_report["model_version"] == challenger
    assert challenger_report["prediction_count"] == 5
    assert challenger_report["scored_prediction_count"] == 4
    assert challenger_report["shadow_error_count"] == 1
    comparison = challenger_report["pairwise_comparison"]
    assert comparison["shared_labeled_event_count"] == 4
    assert comparison["challenger"]["calibration_metrics_available"] is True
    assert comparison["average_precision_delta"] is not None
    assert challenger_report["promotion_gate"] == "INSUFFICIENT_EVIDENCE"
    assert report["promotion_policy"]["automatic_promotion"] is False

    with sessions() as session:
        corrected = session.scalars(
            select(TransactionLabelEvent)
            .where(TransactionLabelEvent.transaction_event_id == event_ids[0])
            .order_by(TransactionLabelEvent.revision)
        ).all()
        assert [item.label_code for item in corrected] == ["FALSE_POSITIVE", "CONFIRMED_FRAUD"]


def test_promotion_requires_immutable_shadow_evidence(tmp_path):
    sessions, ids, champion, challenger = _make_database(tmp_path)
    with sessions() as session:
        assignment = session.get(ModelShadowAssignment, ("testing", challenger))
        deployment = session.get(ModelDeployment, "testing")
        assert assignment is not None and assignment.active
        assert deployment.active_model_version_id == champion

    with pytest.raises(ModelRegistryConflictError, match="shadow-evaluation record"):
        deploy_approved_model(
            sessions,
            challenger,
            environment="testing",
            actor_user_id=ids["admin"],
            rationale="A challenger without an immutable shadow-evaluation record must not promote.",
        )

    with sessions() as session:
        assignment = session.get(ModelShadowAssignment, ("testing", challenger))
        deployment = session.get(ModelDeployment, "testing")
        assert assignment is not None and assignment.active
        assert deployment.active_model_version_id == champion



def test_realtime_persists_champion_and_shadow_scores_in_one_commit(tmp_path):
    sessions, ids, champion, challenger = _make_database(tmp_path)
    now = datetime.now(UTC)
    with sessions() as session:
        event, case = record_realtime_transaction(
            session,
            transaction_ref="t1:p" + "f" * 16 + ":atomic-shadow-score",
            scored_row={
                "model_name": "baseline",
                "model_score": 0.77,
                "score_kind": "calibrated_fraud_probability",
                "decision_threshold": 0.5,
                "risk_percentile": 95.0,
                "risk_tier": "HIGH",
                "payload": {"Amount": 77.0},
            },
            tenant_id=ids["tenant"],
            producer_id="f" * 16,
            event_time=now.isoformat(),
            schema_version="monitoring-v1",
            model_version_id=champion,
            shadow_predictions=[
                {
                    "model_version_id": challenger,
                    "prediction_status": "SCORED",
                    "model_score": 0.62,
                    "score_kind": "calibrated_fraud_probability",
                    "decision_threshold": 0.5,
                    "risk_tier": "HIGH",
                }
            ],
        )
        assert case is not None
        event_id = event.id

    with sessions() as session:
        stored = session.get(TransactionEvent, event_id)
        shadow = session.scalar(
            select(ModelShadowPrediction).where(
                ModelShadowPrediction.transaction_event_id == event_id,
                ModelShadowPrediction.model_version_id == challenger,
            )
        )
        assert stored.model_version_id == champion
        assert stored.score_kind == "calibrated_fraud_probability"
        assert stored.decision_threshold == 0.5
        assert shadow is not None
        assert shadow.prediction_status == "SCORED"
        assert shadow.model_score == 0.62


def test_shadow_predictions_and_label_events_are_append_only(tmp_path):
    sessions, ids, champion, challenger = _make_database(tmp_path)
    event_id, _case_id = _insert_realtime_case(
        sessions,
        ids=ids,
        champion=champion,
        challenger=challenger,
        index=21,
        label_code="CONFIRMED_FRAUD",
        created_at=datetime.now(UTC) - timedelta(days=2),
        shadow_score=0.91,
    )

    with sessions() as session:
        prediction = session.scalar(
            select(ModelShadowPrediction).where(
                ModelShadowPrediction.transaction_event_id == event_id,
                ModelShadowPrediction.model_version_id == challenger,
            )
        )
        prediction.model_score = 0.01
        with pytest.raises(IntegrityError):
            session.commit()
        session.rollback()

    with sessions() as session:
        label = session.scalar(
            select(TransactionLabelEvent).where(
                TransactionLabelEvent.transaction_event_id == event_id
            )
        )
        label.label_code = "FALSE_POSITIVE"
        with pytest.raises(IntegrityError):
            session.commit()
        session.rollback()



def test_500_matured_paired_labels_create_immutable_promotion_evidence(tmp_path):
    sessions, ids, champion, challenger = _make_database(tmp_path)
    now = datetime.now(UTC)
    cohort_time = now - timedelta(hours=48)
    tenant_id = ids["tenant"]

    # Build one deterministic, fully paired matured cohort in a single transaction.
    with sessions() as session:
        for index in range(500):
            is_fraud = index < 50
            label_code = "CONFIRMED_FRAUD" if is_fraud else "FALSE_POSITIVE"
            score = 0.95 if is_fraud else 0.05
            transaction_ref = f"promotion-evidence-{index:04d}"
            case = Case(
                transaction_ref=transaction_ref,
                tenant_id=tenant_id,
                model_name="baseline",
                model_score=score,
                risk_percentile=99.0 if is_fraud else 1.0,
                risk_tier="HIGH" if is_fraud else "LOW",
                status=label_code,
                payload={"Amount": 90.0 if is_fraud else 5.0},
                created_at=cohort_time,
                updated_at=cohort_time,
            )
            session.add(case)
            session.flush()
            event = TransactionEvent(
                transaction_ref=transaction_ref,
                tenant_id=tenant_id,
                producer_id="e" * 16,
                event_time=cohort_time,
                schema_version="monitoring-v1",
                model_name="baseline",
                model_score=score,
                score_kind="calibrated_fraud_probability",
                decision_threshold=0.5,
                model_version_id=champion,
                risk_percentile=99.0 if is_fraud else 1.0,
                risk_tier="HIGH" if is_fraud else "LOW",
                source="promotion-evidence-test",
                case_id=case.id,
                payload={"Amount": 90.0 if is_fraud else 5.0},
                created_at=cohort_time,
            )
            session.add(event)
            session.flush()
            session.add_all(
                [
                    TransactionLabelEvent(
                        transaction_event_id=event.id,
                        case_id=case.id,
                        tenant_id=tenant_id,
                        revision=1,
                        label=is_fraud,
                        label_code=label_code,
                        actor_user_id=ids["reviewer"],
                        rationale="Issuer-confirmed outcome adjudicated by a senior investigator.",
                        created_at=now,
                    ),
                    ModelShadowPrediction(
                        transaction_event_id=event.id,
                        tenant_id=tenant_id,
                        model_version_id=challenger,
                        prediction_status="SCORED",
                        model_score=score,
                        score_kind="calibrated_fraud_probability",
                        decision_threshold=0.5,
                        risk_tier="HIGH" if is_fraud else "LOW",
                        created_at=cohort_time,
                    ),
                ]
            )
        session.commit()

    evidence = record_model_promotion_evidence(
        sessions,
        challenger,
        environment="testing",
        actor_user_id=ids["engineer"],
        rationale="Record a reproducible and fully matured paired evaluation cohort.",
        window_days=30,
        maturation_hours=24,
    )
    assert evidence["gate"] == "ELIGIBLE_FOR_HUMAN_REVIEW"
    assert evidence["labeled_count"] == 500
    assert evidence["positive_count"] == 50
    assert evidence["negative_count"] == 450
    assert evidence["paired_coverage"] == 1.0

    with pytest.raises(ModelRegistryConflictError, match="exact shadow evaluation cohort"):
        record_model_promotion_evidence(
            sessions,
            challenger,
            environment="testing",
            actor_user_id=ids["engineer"],
            rationale="The exact same evidence cohort cannot be recorded twice.",
            window_days=30,
            maturation_hours=24,
        )

    deployment = deploy_approved_model(
        sessions,
        challenger,
        environment="testing",
        actor_user_id=ids["admin"],
        rationale="Promote after independent review of the recorded matured-label evidence.",
    )
    assert deployment["model_version"] == challenger
    assert deployment["governance_action"] == "PROMOTE"
    assert deployment["promotion_evidence_event_id"] == evidence["evidence_event_id"]

    with sessions() as session:
        assignment = session.get(ModelShadowAssignment, ("testing", challenger))
        assert assignment is not None and not assignment.active



def test_matured_label_drift_compares_closed_cohorts_and_emits_advisory_alerts(tmp_path):
    sessions, ids, champion, challenger = _make_database(tmp_path)
    evaluated_at = datetime(2027, 1, 2, 12, tzinfo=UTC)
    latest_end = (evaluated_at - timedelta(hours=24)).replace(
        hour=0, minute=0, second=0, microsecond=0
    )
    first_start = latest_end - timedelta(days=28)
    index = 1000

    # Three baseline cohorts are well-ranked and calibrated. The latest cohort
    # is deliberately inverted to exercise both ranking and calibration alerts.
    for cohort_index in range(4):
        created_at = first_start + timedelta(days=cohort_index * 7 + 2)
        for row_index in range(20):
            is_fraud = row_index < 10
            label_code = "CONFIRMED_FRAUD" if is_fraud else "FALSE_POSITIVE"
            if cohort_index == 3:
                score = 0.1 if is_fraud else 0.9
            else:
                score = 0.9 if is_fraud else 0.1
            _insert_realtime_case(
                sessions,
                ids=ids,
                champion=champion,
                challenger=challenger,
                index=index,
                label_code=label_code,
                created_at=created_at,
                shadow_score=score,
                champion_score=score,
            )
            index += 1

    report = evaluate_matured_label_drift(
        sessions,
        tenant_id=ids["tenant"],
        environment="testing",
        cohort_count=4,
        cohort_days=7,
        baseline_cohorts=3,
        maturation_hours=24,
        minimum_labeled_events=20,
        minimum_class_count=10,
        evaluated_at=evaluated_at,
    )

    assert report["status"] == "ALERTS_PRESENT"
    assert report["champion_model_version"] == champion
    assert len(report["cohorts"]) == 4
    assert report["cohorts"][0]["period_end"] == report["cohorts"][1]["period_start"]
    assert report["cohorts"][1]["period_end"] == report["cohorts"][2]["period_start"]
    assert report["cohorts"][2]["period_end"] == report["cohorts"][3]["period_start"]
    assert all(cohort["sufficient_evidence"] for cohort in report["cohorts"])
    assert report["baseline"]["median_average_precision"] == pytest.approx(1.0)
    assert report["latest_cohort"]["metrics"]["average_precision"] == pytest.approx(0.5)
    assert report["baseline"]["median_brier_score"] == pytest.approx(0.01)
    assert report["latest_cohort"]["metrics"]["brier_score"] == pytest.approx(0.81)
    assert report["latest_cohort"]["label_coverage"] == pytest.approx(1.0)
    assert {alert["code"] for alert in report["alerts"]} == {
        "AVERAGE_PRECISION_DEGRADATION",
        "BRIER_SCORE_DEGRADATION",
    }
    assert report["policy"]["automatic_actions"] is False

    with sessions() as session:
        deployment = session.get(ModelDeployment, "testing")
        assert deployment.active_model_version_id == champion


def test_feature_population_drift_is_separate_from_labelled_performance(tmp_path):
    sessions, ids, champion, challenger = _make_database(tmp_path)
    evaluated_at = datetime(2027, 1, 2, 12, tzinfo=UTC)
    latest_end = (evaluated_at - timedelta(hours=24)).replace(
        hour=0, minute=0, second=0, microsecond=0
    )
    first_start = latest_end - timedelta(days=28)
    index = 3000

    # Keep score/label performance constant while shifting one model input.
    for cohort_index in range(4):
        created_at = first_start + timedelta(days=cohort_index * 7 + 2)
        for row_index in range(30):
            is_fraud = row_index < 15
            label_code = "CONFIRMED_FRAUD" if is_fraud else "FALSE_POSITIVE"
            amount = float(row_index + 1 + (1000 if cohort_index == 3 else 0))
            velocity = float((row_index % 7) + 1)
            score = 0.9 if is_fraud else 0.1
            _insert_realtime_case(
                sessions,
                ids=ids,
                champion=champion,
                challenger=challenger,
                index=index,
                label_code=label_code,
                created_at=created_at,
                shadow_score=score,
                champion_score=score,
                payload={"amount": amount, "velocity": velocity},
            )
            index += 1

    report = evaluate_matured_label_drift(
        sessions,
        tenant_id=ids["tenant"],
        environment="testing",
        cohort_count=4,
        cohort_days=7,
        baseline_cohorts=3,
        maturation_hours=24,
        minimum_labeled_events=30,
        minimum_class_count=15,
        minimum_feature_events=30,
        evaluated_at=evaluated_at,
    )

    assert report["status"] == "ALERTS_PRESENT"
    assert report["feature_drift"]["status"] == "DRIFT_PRESENT"
    assert report["feature_drift"]["reference_event_count"] == 90
    assert report["feature_drift"]["current_event_count"] == 30
    feature_rows = {
        item["feature"]: item for item in report["feature_drift"]["features"]
    }
    assert feature_rows["amount"]["status"] == "drift"
    assert feature_rows["amount"]["psi"] >= 0.25
    assert feature_rows["velocity"]["status"] == "stable"
    assert report["latest_cohort"]["metrics"]["average_precision"] == pytest.approx(1.0)
    assert report["latest_cohort"]["metrics"]["brier_score"] == pytest.approx(0.01)
    assert report["monitoring_domains"]["input_feature_drift"]["status"] == "DRIFT_PRESENT"
    assert (
        report["monitoring_domains"]["labelled_model_performance"]["status"]
        == "NO_DEGRADATION_ALERT"
    )
    assert {item["code"] for item in report["alerts"]} == {
        "FEATURE_DISTRIBUTION_DRIFT"
    }
    # The monitoring report is strict-JSON safe for PostgreSQL JSONB persistence.
    json.dumps(report, allow_nan=False)
    # Raw transaction values are never copied into the monitoring result.
    assert "1001.0" not in str(report)
    assert "1002.0" not in str(report)


def test_feature_missingness_shift_is_reported_when_psi_has_too_few_values(tmp_path):
    sessions, ids, champion, challenger = _make_database(tmp_path)
    evaluated_at = datetime(2027, 1, 2, 12, tzinfo=UTC)
    latest_end = (evaluated_at - timedelta(hours=24)).replace(
        hour=0, minute=0, second=0, microsecond=0
    )
    first_start = latest_end - timedelta(days=28)
    index = 5000

    for cohort_index in range(4):
        created_at = first_start + timedelta(days=cohort_index * 7 + 2)
        for row_index in range(30):
            is_fraud = row_index < 15
            label_code = "CONFIRMED_FRAUD" if is_fraud else "FALSE_POSITIVE"
            amount = (
                None
                if cohort_index == 3 and row_index < 20
                else float(row_index + 1)
            )
            score = 0.9 if is_fraud else 0.1
            _insert_realtime_case(
                sessions,
                ids=ids,
                champion=champion,
                challenger=challenger,
                index=index,
                label_code=label_code,
                created_at=created_at,
                shadow_score=score,
                champion_score=score,
                payload={"amount": amount, "velocity": float(row_index % 7)},
            )
            index += 1

    report = evaluate_matured_label_drift(
        sessions,
        tenant_id=ids["tenant"],
        environment="testing",
        cohort_count=4,
        cohort_days=7,
        baseline_cohorts=3,
        maturation_hours=24,
        minimum_labeled_events=30,
        minimum_class_count=15,
        minimum_feature_events=30,
        evaluated_at=evaluated_at,
    )

    amount = next(
        item for item in report["feature_drift"]["features"]
        if item["feature"] == "amount"
    )
    assert report["feature_drift"]["status"] == "DRIFT_PRESENT"
    assert amount["psi"] is None
    assert amount["current_valid_count"] == 10
    assert amount["current_missing_rate"] == pytest.approx(20 / 30)
    assert amount["missing_rate_delta"] == pytest.approx(20 / 30)
    assert amount["status"] == "drift"
    json.dumps(report, allow_nan=False)


def test_feature_schema_mismatch_suppresses_psi_and_emits_contract_alert(tmp_path):
    sessions, ids, champion, challenger = _make_database(tmp_path)
    evaluated_at = datetime(2027, 1, 2, 12, tzinfo=UTC)
    latest_end = (evaluated_at - timedelta(hours=24)).replace(
        hour=0, minute=0, second=0, microsecond=0
    )
    first_start = latest_end - timedelta(days=28)
    index = 4000

    for cohort_index in range(4):
        created_at = first_start + timedelta(days=cohort_index * 7 + 2)
        for row_index in range(20):
            is_fraud = row_index < 10
            label_code = "CONFIRMED_FRAUD" if is_fraud else "FALSE_POSITIVE"
            payload = {
                "amount": float(row_index + (500 if cohort_index == 3 else 0)),
                "velocity": float(row_index % 5),
            }
            if cohort_index == 3 and row_index == 0:
                payload["new_provider_field"] = 1.0
            score = 0.9 if is_fraud else 0.1
            _insert_realtime_case(
                sessions,
                ids=ids,
                champion=champion,
                challenger=challenger,
                index=index,
                label_code=label_code,
                created_at=created_at,
                shadow_score=score,
                champion_score=score,
                payload=payload,
            )
            index += 1

    report = evaluate_matured_label_drift(
        sessions,
        tenant_id=ids["tenant"],
        environment="testing",
        cohort_count=4,
        cohort_days=7,
        baseline_cohorts=3,
        maturation_hours=24,
        minimum_labeled_events=20,
        minimum_class_count=10,
        minimum_feature_events=20,
        evaluated_at=evaluated_at,
    )

    assert report["feature_drift"]["status"] == "FEATURE_SCHEMA_MISMATCH"
    assert report["feature_drift"]["features"] == []
    assert report["monitoring_domains"]["input_feature_drift"]["status"] == (
        "FEATURE_SCHEMA_MISMATCH"
    )
    assert report["monitoring_domains"]["labelled_model_performance"]["status"] == (
        "NO_DEGRADATION_ALERT"
    )
    assert {item["code"] for item in report["alerts"]} == {
        "FEATURE_SCHEMA_OR_PAYLOAD_ISSUE"
    }


def test_source_schema_version_change_suppresses_feature_psi(tmp_path):
    sessions, ids, champion, challenger = _make_database(tmp_path)
    evaluated_at = datetime(2027, 1, 2, 12, tzinfo=UTC)
    latest_end = (evaluated_at - timedelta(hours=24)).replace(
        hour=0, minute=0, second=0, microsecond=0
    )
    first_start = latest_end - timedelta(days=28)
    index = 6000

    for cohort_index in range(4):
        created_at = first_start + timedelta(days=cohort_index * 7 + 2)
        for row_index in range(20):
            is_fraud = row_index < 10
            label_code = "CONFIRMED_FRAUD" if is_fraud else "FALSE_POSITIVE"
            score = 0.9 if is_fraud else 0.1
            _insert_realtime_case(
                sessions,
                ids=ids,
                champion=champion,
                challenger=challenger,
                index=index,
                label_code=label_code,
                created_at=created_at,
                shadow_score=score,
                champion_score=score,
                payload={
                    "amount": float(row_index + (1000 if cohort_index == 3 else 0)),
                    "velocity": float(row_index % 5),
                },
                schema_version="monitoring-v2" if cohort_index == 3 else "monitoring-v1",
            )
            index += 1

    report = evaluate_matured_label_drift(
        sessions,
        tenant_id=ids["tenant"],
        environment="testing",
        cohort_count=4,
        cohort_days=7,
        baseline_cohorts=3,
        maturation_hours=24,
        minimum_labeled_events=20,
        minimum_class_count=10,
        minimum_feature_events=20,
        evaluated_at=evaluated_at,
    )

    assert report["feature_drift"]["status"] == "SOURCE_SCHEMA_VERSION_MISMATCH"
    assert report["feature_drift"]["features"] == []
    assert report["monitoring_domains"]["input_feature_drift"]["status"] == (
        "SOURCE_SCHEMA_VERSION_MISMATCH"
    )
    assert report["monitoring_domains"]["labelled_model_performance"]["status"] == (
        "NO_DEGRADATION_ALERT"
    )


def test_matured_label_drift_suppresses_performance_alerts_without_baseline_evidence(tmp_path):
    sessions, ids, champion, challenger = _make_database(tmp_path)
    evaluated_at = datetime(2027, 1, 2, 12, tzinfo=UTC)
    latest_end = (evaluated_at - timedelta(hours=24)).replace(
        hour=0, minute=0, second=0, microsecond=0
    )
    latest_start = latest_end - timedelta(days=7)

    for row_index in range(20):
        is_fraud = row_index < 10
        label_code = "CONFIRMED_FRAUD" if is_fraud else "FALSE_POSITIVE"
        _insert_realtime_case(
            sessions,
            ids=ids,
            champion=champion,
            challenger=challenger,
            index=2000 + row_index,
            label_code=label_code,
            created_at=latest_start + timedelta(days=2),
            shadow_score=0.9 if is_fraud else 0.1,
            champion_score=0.9 if is_fraud else 0.1,
        )

    report = evaluate_matured_label_drift(
        sessions,
        tenant_id=ids["tenant"],
        environment="testing",
        cohort_count=4,
        cohort_days=7,
        baseline_cohorts=3,
        maturation_hours=24,
        minimum_labeled_events=20,
        minimum_class_count=10,
        evaluated_at=evaluated_at,
    )

    assert report["status"] == "INSUFFICIENT_BASELINE_COHORTS"
    assert report["baseline"] is None
    assert not any(
        alert["code"] in {
            "AVERAGE_PRECISION_DEGRADATION",
            "BRIER_SCORE_DEGRADATION",
            "LABEL_PREVALENCE_SHIFT",
        }
        for alert in report["alerts"]
    )



def test_monitoring_runs_incidents_and_operator_lifecycle_are_durable(tmp_path):
    sessions, ids, champion, _challenger = _make_database(tmp_path)
    now = datetime.now(UTC)
    first_report = {
        "tenant_id": ids["tenant"],
        "environment": "testing",
        "champion_model_version": champion,
        "status": "ALERTS_PRESENT",
        "evaluated_at": now.isoformat(),
        "alerts": [
            {
                "code": "AVERAGE_PRECISION_DEGRADATION",
                "severity": "warning",
                "observed": 0.30,
                "baseline": 0.55,
                "delta": -0.25,
                "message": "Latest matured cohort has degraded.",
            }
        ],
        "cohorts": [],
    }
    first = persist_matured_label_drift_run(
        sessions,
        first_report,
        tenant_id=ids["tenant"],
        environment="testing",
        notifications_enabled=True,
    )
    second_report = {
        **first_report,
        "evaluated_at": (now + timedelta(hours=1)).isoformat(),
        "alerts": [
            {
                **first_report["alerts"][0],
                "observed": 0.28,
                "delta": -0.27,
            }
        ],
    }
    second = persist_matured_label_drift_run(
        sessions,
        second_report,
        tenant_id=ids["tenant"],
        environment="testing",
        notifications_enabled=True,
    )

    assert first["run_id"] != second["run_id"]
    assert first["report_sha256"] != second["report_sha256"]
    stored_run = get_matured_label_monitoring_run(
        sessions,
        tenant_id=ids["tenant"],
        run_id=first["run_id"],
    )
    assert stored_run["integrity_valid"] is True
    assert stored_run["calculated_sha256"] == first["report_sha256"]
    assert stored_run["report"]["status"] == "ALERTS_PRESENT"
    with pytest.raises(ValueError, match="not found"):
        get_matured_label_monitoring_run(
            sessions,
            tenant_id=ids["tenant"] + 999,
            run_id=first["run_id"],
        )
    assert first["alert_ids"] == second["alert_ids"]
    assert first["notifications_queued"] == second["notifications_queued"] == 1

    alert_id = first["alert_ids"][0]
    alerts = list_matured_label_monitoring_alerts(
        sessions,
        tenant_id=ids["tenant"],
        status="OPEN",
    )
    assert len(alerts) == 1
    assert alerts[0]["id"] == alert_id
    assert alerts[0]["occurrence_count"] == 2
    assert alerts[0]["status"] == "OPEN"
    assert len(list_matured_label_monitoring_alert_events(
        sessions,
        tenant_id=ids["tenant"],
        alert_id=alert_id,
    )) == 2

    with pytest.raises(ValueError, match="between 20 and 500"):
        transition_matured_label_monitoring_alert(
            sessions,
            tenant_id=ids["tenant"],
            alert_id=alert_id,
            actor_user_id=ids["admin"],
            action="ACKNOWLEDGED",
            rationale="Too short.",
        )

    acknowledged = transition_matured_label_monitoring_alert(
        sessions,
        tenant_id=ids["tenant"],
        alert_id=alert_id,
        actor_user_id=ids["admin"],
        action="ACKNOWLEDGED",
        rationale="Reviewed the drift evidence and assigned the model-risk follow-up.",
    )
    assert acknowledged["status"] == "ACKNOWLEDGED"
    with pytest.raises(ValueError, match="must be open before it can be acknowledged"):
        transition_matured_label_monitoring_alert(
            sessions,
            tenant_id=ids["tenant"],
            alert_id=alert_id,
            actor_user_id=ids["admin"],
            action="ACKNOWLEDGED",
            rationale="Attempt to acknowledge the same incident more than once.",
        )

    resolved = transition_matured_label_monitoring_alert(
        sessions,
        tenant_id=ids["tenant"],
        alert_id=alert_id,
        actor_user_id=ids["admin"],
        action="RESOLVED",
        rationale="Reviewed the refreshed cohort and confirmed the alert condition cleared.",
    )
    assert resolved["status"] == "RESOLVED"
    history = list_matured_label_monitoring_alert_events(
        sessions,
        tenant_id=ids["tenant"],
        alert_id=alert_id,
    )
    assert [item["action"] for item in history] == [
        "OPENED",
        "REPEATED",
        "ACKNOWLEDGED",
        "RESOLVED",
    ]
    assert history[-1]["actor_user_id"] == ids["admin"]

    third_report = {
        **first_report,
        "evaluated_at": (now + timedelta(hours=2)).isoformat(),
    }
    third = persist_matured_label_drift_run(
        sessions,
        third_report,
        tenant_id=ids["tenant"],
        environment="testing",
    )
    assert third["alert_ids"][0] != alert_id
    assert list_matured_label_monitoring_alerts(
        sessions,
        tenant_id=ids["tenant"],
        status="OPEN",
    )[0]["status"] == "OPEN"

    with sessions() as session:
        assert session.scalar(select(func.count(ModelMonitoringRun.id))) == 3
        assert session.scalar(select(func.count(ModelMonitoringAlertEvent.id))) == 5
        assert session.scalar(select(func.count(ModelMonitoringNotification.id))) == 2
        immutable_run = session.get(ModelMonitoringRun, first["run_id"])
        immutable_run.report_sha256 = "0" * 64
        with pytest.raises(IntegrityError):
            session.commit()
        session.rollback()


def test_monitoring_alert_state_cannot_change_without_append_only_audit_event(tmp_path):
    sessions, ids, champion, _challenger = _make_database(tmp_path)
    report = {
        "tenant_id": ids["tenant"],
        "environment": "testing",
        "champion_model_version": champion,
        "status": "ALERTS_PRESENT",
        "evaluated_at": datetime.now(UTC).isoformat(),
        "alerts": [{"code": "LABEL_PREVALENCE_SHIFT", "severity": "info", "ratio": 3.0}],
    }
    persisted = persist_matured_label_drift_run(
        sessions,
        report,
        tenant_id=ids["tenant"],
        environment="testing",
    )
    alert_id = persisted["alert_ids"][0]
    with sessions() as session:
        alert = session.get(ModelMonitoringAlert, alert_id)
        alert.occurrence_count = 7
        with pytest.raises(IntegrityError):
            session.commit()
        session.rollback()

    with sessions() as session:
        alert = session.get(ModelMonitoringAlert, alert_id)
        alert.status = "RESOLVED"
        with pytest.raises(IntegrityError):
            session.commit()
        session.rollback()

    with sessions() as session:
        event = session.scalar(select(ModelMonitoringAlertEvent))
        event.rationale = "Tampered audit evidence."
        with pytest.raises(IntegrityError):
            session.commit()
        session.rollback()



def test_monitoring_notification_outbox_retries_with_backoff_and_dead_letters(
    tmp_path,
    monkeypatch,
):
    import fraudlens.monitoring_notifications as notifications

    sessions, ids, champion, _challenger = _make_database(tmp_path)
    report = {
        "tenant_id": ids["tenant"],
        "environment": "testing",
        "champion_model_version": champion,
        "status": "ALERTS_PRESENT",
        "evaluated_at": datetime.now(UTC).isoformat(),
        "alerts": [
            {
                "code": "BRIER_SCORE_DEGRADATION",
                "severity": "warning",
                "observed": 0.24,
                "baseline": 0.10,
            }
        ],
    }
    persist_matured_label_drift_run(
        sessions,
        report,
        tenant_id=ids["tenant"],
        environment="testing",
        notifications_enabled=True,
    )

    disabled = notifications.deliver_due_monitoring_notifications(
        sessions,
        tenant_id=ids["tenant"],
        webhook_url=None,
        webhook_secret=None,
    )
    assert disabled == {
        "enabled": False,
        "claimed": 0,
        "sent": 0,
        "retried": 0,
        "dead": 0,
    }

    calls = []

    def failed_delivery(**kwargs):
        calls.append(kwargs)
        raise RuntimeError("HTTP_503")

    monkeypatch.setattr(notifications, "_send_signed_webhook", failed_delivery)
    first_attempt = notifications.deliver_due_monitoring_notifications(
        sessions,
        tenant_id=ids["tenant"],
        webhook_url="https://hooks.example.com/fraudlens",
        webhook_secret="test-signing-secret-that-is-at-least-32-characters",
        max_attempts=2,
    )
    assert first_attempt["claimed"] == 1
    assert first_attempt["retried"] == 1
    assert first_attempt["dead"] == 0

    with sessions() as session:
        notification = session.scalar(select(ModelMonitoringNotification))
        assert notification.status == "PENDING"
        assert notification.attempts == 1
        assert notification.last_error == "HTTP_503"
        retry_at = notification.available_at + timedelta(seconds=1)

    second_attempt = notifications.deliver_due_monitoring_notifications(
        sessions,
        tenant_id=ids["tenant"],
        webhook_url="https://hooks.example.com/fraudlens",
        webhook_secret="test-signing-secret-that-is-at-least-32-characters",
        max_attempts=2,
        now=retry_at,
    )
    assert second_attempt["claimed"] == 1
    assert second_attempt["dead"] == 1
    assert len(calls) == 2

    with sessions() as session:
        notification = session.scalar(select(ModelMonitoringNotification))
        assert notification.status == "DEAD"
        assert notification.attempts == 2
        assert notification.last_error == "HTTP_503"
