"""Flask application factory for batch upload, streaming scoring and investigations."""

from __future__ import annotations

import json
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pandas as pd
from flask import (
    Flask,
    Response,
    flash,
    jsonify,
    redirect,
    render_template,
    request,
    stream_with_context,
    url_for,
)
from sqlalchemy import func, select

from fraudlens.config import Settings, ensure_project_dirs
from fraudlens.explain import explain_with_shap
from fraudlens.realtime import (
    TransactionValidationError,
    score_transaction,
    validate_transaction_payload,
)
from fraudlens.scoring import load_bundle, score_dataframe
from fraudlens.storage import (
    AuditEvent,
    Case,
    DuplicateTransactionError,
    TransactionEvent,
    create_cases,
    init_database,
    record_realtime_transaction,
)

ALLOWED_STATUSES = {"NEW", "IN_REVIEW", "CONFIRMED_FRAUD", "FALSE_POSITIVE", "ESCALATED"}


def _event_dict(event: TransactionEvent) -> dict:
    return {
        "id": event.id,
        "transaction_id": event.transaction_ref,
        "model_name": event.model_name,
        "model_score": event.model_score,
        "risk_percentile": event.risk_percentile,
        "risk_tier": event.risk_tier,
        "source": event.source,
        "scenario": event.scenario,
        "case_id": event.case_id,
        "created_at": event.created_at.isoformat() if event.created_at else None,
        "amount": event.payload.get("Amount", event.payload.get("amount")),
    }


def _summary(session) -> dict:
    now = datetime.now(UTC)
    one_minute_ago = now - timedelta(minutes=1)
    total = session.scalar(select(func.count(TransactionEvent.id))) or 0
    last_minute = session.scalar(
        select(func.count(TransactionEvent.id)).where(TransactionEvent.created_at >= one_minute_ago)
    ) or 0
    flagged = session.scalar(
        select(func.count(TransactionEvent.id)).where(TransactionEvent.risk_tier.in_(["HIGH", "MEDIUM"]))
    ) or 0
    open_cases = session.scalar(
        select(func.count(Case.id)).where(Case.status.in_(["NEW", "IN_REVIEW", "ESCALATED"]))
    ) or 0
    high_risk = session.scalar(
        select(func.count(TransactionEvent.id)).where(TransactionEvent.risk_tier == "HIGH")
    ) or 0
    return {
        "total_transactions": int(total),
        "transactions_last_minute": int(last_minute),
        "flagged_transactions": int(flagged),
        "high_risk_transactions": int(high_risk),
        "open_cases": int(open_cases),
        "server_time": now.isoformat(),
    }


def create_app(settings: Settings | None = None) -> Flask:
    cfg = settings or Settings.from_env()
    ensure_project_dirs(cfg)
    app = Flask(__name__)
    app.config.update(
        SECRET_KEY=cfg.secret_key,
        MAX_CONTENT_LENGTH=cfg.max_upload_mb * 1024 * 1024,
        JSON_SORT_KEYS=False,
        FRAUDLENS_SETTINGS=cfg,
    )
    session_factory = init_database(cfg.database_url)
    app.extensions["fraudlens_session_factory"] = session_factory
    bundle_cache: dict = {"mtime_ns": None, "value": None}

    def get_bundle_cached():
        if not cfg.model_bundle.exists():
            raise FileNotFoundError(f"Model bundle not found: {cfg.model_bundle}. Run fraudlens train first.")
        modified = cfg.model_bundle.stat().st_mtime_ns
        if bundle_cache["value"] is None or bundle_cache["mtime_ns"] != modified:
            bundle_cache["value"] = load_bundle(cfg.model_bundle)
            bundle_cache["mtime_ns"] = modified
        return bundle_cache["value"]

    app.extensions["fraudlens_get_bundle"] = get_bundle_cached

    @app.get("/")
    def dashboard():
        with session_factory() as session:
            total = session.scalar(select(func.count(Case.id))) or 0
            open_count = session.scalar(select(func.count(Case.id)).where(Case.status.in_(["NEW", "IN_REVIEW", "ESCALATED"]))) or 0
            high_count = session.scalar(select(func.count(Case.id)).where(Case.risk_tier == "HIGH")) or 0
            cases = session.scalars(select(Case).order_by(Case.model_score.desc()).limit(50)).all()
            summary = _summary(session)
            recent_events = session.scalars(
                select(TransactionEvent).order_by(TransactionEvent.id.desc()).limit(20)
            ).all()
        model_ready = cfg.model_bundle.exists()
        return render_template(
            "dashboard.html", cases=cases, total=total, open_count=open_count,
            high_count=high_count, summary=summary,
            recent_events=[_event_dict(event) for event in recent_events],
            model_ready=model_ready,
        )

    @app.get("/health")
    @app.get("/api/health")
    def health():
        model_ready = cfg.model_bundle.exists()
        return jsonify({
            "status": "ready" if model_ready else "model_required",
            "model_bundle_available": model_ready,
            "database": "connected",
            "mode": "local_real_time_simulation",
        })

    @app.post("/api/transactions")
    def ingest_transaction():
        try:
            bundle = get_bundle_cached()
        except (FileNotFoundError, ValueError) as exc:
            return jsonify({"error": str(exc), "code": "MODEL_NOT_READY"}), 503

        body = request.get_json(silent=True)
        try:
            transaction_ref, features, source, scenario = validate_transaction_payload(
                body, bundle["feature_columns"]
            )
        except TransactionValidationError as exc:
            return jsonify({"error": str(exc), "code": "INVALID_TRANSACTION"}), 400

        try:
            scored = score_transaction(features, bundle)
            with session_factory() as session:
                event, case = record_realtime_transaction(
                    session,
                    transaction_ref=transaction_ref,
                    scored_row=scored,
                    source=source,
                    scenario=scenario,
                )
        except DuplicateTransactionError as exc:
            return jsonify({"error": str(exc), "code": "DUPLICATE_TRANSACTION"}), 409
        except Exception as exc:
            app.logger.exception("Transaction scoring or persistence failed")
            return jsonify({"error": f"Transaction could not be processed: {exc}", "code": "SCORING_FAILED"}), 422

        return jsonify({
            "transaction_id": event.transaction_ref,
            "model_name": event.model_name,
            "model_score": event.model_score,
            "score_type": "raw_model_score_not_calibrated_probability",
            "risk_percentile": event.risk_percentile,
            "risk_tier": event.risk_tier,
            "decision_threshold": scored["decision_threshold"],
            "case_created": case is not None,
            "case_id": case.id if case else None,
            "message": "Scored and queued for human review." if case else "Scored; no investigation case opened.",
        }), 201

    @app.get("/api/realtime/summary")
    def realtime_summary():
        with session_factory() as session:
            return jsonify(_summary(session))

    @app.get("/api/realtime/events")
    def recent_realtime_events():
        try:
            after_id = max(0, int(request.args.get("after", "0")))
            limit = min(max(1, int(request.args.get("limit", "50"))), 200)
        except ValueError:
            return jsonify({"error": "after and limit must be integers."}), 400
        with session_factory() as session:
            events = session.scalars(
                select(TransactionEvent)
                .where(TransactionEvent.id > after_id)
                .order_by(TransactionEvent.id.asc())
                .limit(limit)
            ).all()
            return jsonify({"events": [_event_dict(event) for event in events]})

    @app.get("/api/stream")
    def event_stream():
        last_event_id = request.headers.get("Last-Event-ID")
        try:
            initial_cursor = max(0, int(last_event_id if last_event_id is not None else request.args.get("after", "0")))
        except ValueError:
            initial_cursor = 0
        if last_event_id is None and "after" not in request.args:
            with session_factory() as session:
                initial_cursor = session.scalar(select(func.max(TransactionEvent.id))) or 0

        @stream_with_context
        def generate():
            cursor = initial_cursor
            while True:
                with session_factory() as session:
                    events = session.scalars(
                        select(TransactionEvent)
                        .where(TransactionEvent.id > cursor)
                        .order_by(TransactionEvent.id.asc())
                        .limit(100)
                    ).all()
                    summary = _summary(session)
                    for event in events:
                        cursor = max(cursor, event.id)
                        yield f"id: {event.id}\nevent: transaction\ndata: {json.dumps(_event_dict(event))}\n\n"
                yield f"event: summary\ndata: {json.dumps(summary)}\n\n"
                yield ": heartbeat\n\n"
                time.sleep(1.0)

        return Response(
            generate(),
            mimetype="text/event-stream",
            headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no", "Connection": "keep-alive"},
        )

    @app.get("/cases/<int:case_id>")
    def case_detail(case_id: int):
        with session_factory() as session:
            case = session.get(Case, case_id)
            if case is None:
                flash("Case not found.", "error")
                return redirect(url_for("dashboard"))
            events = list(case.audit_events)
            explanation_rows = []
            explanation_error = None
            try:
                bundle = get_bundle_cached()
                model = bundle["models"][case.model_name]
                features = bundle["feature_columns"]
                feature_values = {name: case.payload[name] for name in features}
                transaction = pd.DataFrame([feature_values], columns=features)
                explanations = explain_with_shap(
                    model,
                    case.model_name,
                    transaction,
                    background=bundle.get("background_features"),
                )
                explanation_rows = explanations.head(8).to_dict("records")
            except Exception as exc:
                explanation_error = str(exc)
            return render_template(
                "case_detail.html", case=case, events=events, statuses=sorted(ALLOWED_STATUSES),
                explanations=explanation_rows, explanation_error=explanation_error,
            )

    @app.post("/cases/<int:case_id>/review")
    def review_case(case_id: int):
        status = request.form.get("status", "").strip().upper()
        analyst = request.form.get("analyst", "").strip()[:120]
        notes = request.form.get("notes", "").strip()[:5000]
        if status not in ALLOWED_STATUSES:
            flash("Invalid case status.", "error")
            return redirect(url_for("case_detail", case_id=case_id))
        with session_factory() as session:
            case = session.get(Case, case_id)
            if case is None:
                flash("Case not found.", "error")
                return redirect(url_for("dashboard"))
            old_status = case.status
            case.status = status
            case.analyst = analyst or None
            case.notes = notes or None
            case.updated_at = datetime.now(UTC)
            session.add(AuditEvent(
                case_id=case.id,
                actor=analyst or "demo-user",
                action="CASE_REVIEW_UPDATED",
                details=f"status: {old_status} -> {status}; notes_updated={bool(notes)}",
            ))
            session.commit()
        flash("Review decision saved.", "success")
        return redirect(url_for("case_detail", case_id=case_id))

    @app.post("/score")
    def score_upload():
        upload = request.files.get("file")
        if upload is None or not upload.filename:
            flash("Choose a CSV file to score.", "error")
            return redirect(url_for("dashboard"))
        if Path(upload.filename).suffix.lower() != ".csv":
            flash("Only CSV uploads are supported.", "error")
            return redirect(url_for("dashboard"))
        try:
            frame = pd.read_csv(upload, low_memory=False)
            bundle = get_bundle_cached()
            scored = score_dataframe(frame, bundle)
            with session_factory() as session:
                count = create_cases(session, scored)
            flash(f"Scored {len(scored)} transactions; added {count} cases to the queue.", "success")
        except Exception as exc:  # Surface input/model validation to the user; do not suppress it.
            flash(f"Scoring failed: {exc}", "error")
        return redirect(url_for("dashboard"))

    return app
