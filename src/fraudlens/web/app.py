"""Authenticated Flask application for batch scoring and investigation."""

from __future__ import annotations

import hashlib
import json
import logging
import secrets
import time
from datetime import UTC, datetime, timedelta
from io import BytesIO
from pathlib import Path
from urllib.parse import urlsplit

import pandas as pd
from authlib.integrations.flask_client import OAuth
from flask import (
    Flask,
    Response,
    flash,
    g,
    jsonify,
    redirect,
    render_template,
    request,
    send_file,
    stream_with_context,
    url_for,
)
from flask import session as browser_session
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from flask_login import LoginManager, current_user, login_required, login_user, logout_user
from flask_wtf.csrf import CSRFProtect
from sqlalchemy import func, select, text
from werkzeug.security import check_password_hash
from werkzeug.utils import secure_filename

from fraudlens.config import Settings, ensure_project_dirs
from fraudlens.explain import explain_with_shap
from fraudlens.feature_provider import (
    DevelopmentFeatureVectorProvider,
    FeatureProviderError,
    load_feature_provider,
    validate_provider_result,
)
from fraudlens.intelligence import analyze_transactions
from fraudlens.intelligence.demo_data import generate_demo_transactions
from fraudlens.model_monitoring import (
    evaluate_delayed_label_performance,
    evaluate_matured_label_drift,
    get_matured_label_monitoring_run,
    list_matured_label_monitoring_alert_events,
    list_matured_label_monitoring_alerts,
    list_matured_label_monitoring_runs,
    transition_matured_label_monitoring_alert,
)
from fraudlens.model_registry import (
    ModelRegistryConflictError,
    ModelRegistryError,
    ModelRegistryNotFoundError,
    ModelRegistryPermissionError,
    approve_model_version,
    deploy_approved_model,
    describe_model_version,
    get_active_model_artifact,
    get_active_model_deployment,
    list_active_model_shadows,
    list_governance_events,
    list_model_versions,
    record_model_promotion_evidence,
    register_signed_model_bundle,
    reject_model_version,
    resolve_model_artifact_path,
    start_model_shadow,
    stop_model_shadow,
    verify_model_governance_chain,
)
from fraudlens.realtime import (
    TransactionValidationError,
    scoped_transaction_reference,
    score_transaction,
    validate_transaction_envelope,
)
from fraudlens.scoring import load_bundle, score_dataframe
from fraudlens.security import (
    BATCH_SCORE_ROLES,
    CASE_READ_ROLES,
    CASE_REVIEW_ROLES,
    DASHBOARD_ROLES,
    producer_rate_limit_key,
    require_producer,
    require_roles,
)
from fraudlens.storage import (
    AuditEvent,
    Case,
    ConsumedEventReceipt,
    DuplicateTransactionError,
    FinancialInvestigation,
    FinancialInvestigationEvent,
    FinancialInvestigationFinding,
    OutboxEvent,
    Tenant,
    TransactionEvent,
    User,
    append_audit_event,
    append_financial_investigation_event,
    append_transaction_label,
    authenticate_producer_client,
    create_cases,
    create_financial_investigation,
    init_database,
    issue_producer_access_token,
    record_realtime_transaction,
    revoke_producer_access_token,
    tenant_session,
    verify_financial_investigation_chain,
)

ALLOWED_STATUSES = {"NEW", "IN_REVIEW", "CONFIRMED_FRAUD", "FALSE_POSITIVE", "ESCALATED"}
API_BODY_LIMIT = 1024 * 1024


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
        "event_time": event.event_time.isoformat() if event.event_time else None,
        "schema_version": event.schema_version,
        "case_id": event.case_id,
        "created_at": event.created_at.isoformat() if event.created_at else None,
        "amount": event.payload.get("Amount", event.payload.get("amount")),
        "source_provenance": {
            "verified": bool(event.provenance_verified),
            "source_system": event.source_system,
            "source_record_id": event.source_record_id,
            "source_version": event.source_version,
            "signing_key_id": event.source_key_id,
        } if event.provenance_verified else None,
    }


def _summary(session, tenant_id: int) -> dict:
    now = datetime.now(UTC)
    one_minute_ago = now - timedelta(minutes=1)
    total = session.scalar(select(func.count(TransactionEvent.id)).where(TransactionEvent.tenant_id == tenant_id)) or 0
    last_minute = session.scalar(
        select(func.count(TransactionEvent.id)).where(
            TransactionEvent.tenant_id == tenant_id,
            TransactionEvent.created_at >= one_minute_ago,
        )
    ) or 0
    flagged = session.scalar(
        select(func.count(TransactionEvent.id)).where(
            TransactionEvent.tenant_id == tenant_id,
            TransactionEvent.risk_tier.in_(["HIGH", "MEDIUM"]),
        )
    ) or 0
    open_cases = session.scalar(
        select(func.count(Case.id)).where(
            Case.tenant_id == tenant_id,
            Case.status.in_(["NEW", "IN_REVIEW", "ESCALATED"]),
        )
    ) or 0
    high_risk = session.scalar(
        select(func.count(TransactionEvent.id)).where(
            TransactionEvent.tenant_id == tenant_id,
            TransactionEvent.risk_tier == "HIGH",
        )
    ) or 0
    return {
        "total_transactions": int(total),
        "transactions_last_minute": int(last_minute),
        "flagged_transactions": int(flagged),
        "high_risk_transactions": int(high_risk),
        "open_cases": int(open_cases),
        "server_time": now.isoformat(),
    }


def _safe_redirect_target(candidate: str | None) -> str | None:
    if not candidate or not candidate.startswith("/"):
        return None
    # Browsers normalize backslashes and strip/control whitespace when parsing
    # special-scheme URLs. Reject these before urllib.parse can approve a value
    # that the browser would interpret differently.
    if "\\" in candidate or any(
        character.isspace() or ord(character) < 0x20 or ord(character) == 0x7F
        for character in candidate
    ):
        return None
    if candidate.startswith("//"):
        return None
    parsed = urlsplit(candidate)
    if parsed.scheme or parsed.netloc:
        return None
    return candidate


def _broker_metrics(broker_url: str | None) -> dict:
    """Return bounded Redis Streams health without exposing broker endpoints.

    Pending-age inspection is capped at 100 entries per consumer group so the
    admin endpoint remains bounded even when a stream has a large pending list.
    The metrics describe the shared broker, not a single tenant.
    """
    if not broker_url:
        return {"status": "not_configured"}
    client = None
    try:
        from redis import Redis

        client = Redis.from_url(
            broker_url,
            decode_responses=True,
            socket_connect_timeout=1.0,
            socket_timeout=2.0,
            health_check_interval=30,
        )
        client.ping()
        stream_name = "fraudlens:events"
        groups = []
        if client.exists(stream_name):
            for group in client.xinfo_groups(stream_name):
                group_name = str(group.get("name", ""))
                pending = int(group.get("pending", 0) or 0)
                pending_age_status = "not_applicable"
                stale_pending_sample_count = 0
                max_sampled_pending_idle_ms = None
                if pending:
                    try:
                        stale_entries = client.xpending_range(
                            stream_name,
                            group_name,
                            min="-",
                            max="+",
                            count=100,
                            idle=300_000,
                        )
                        pending_age_status = "available"
                        stale_pending_sample_count = len(stale_entries or [])
                        sampled_ages = []
                        for entry in stale_entries or []:
                            raw_age = entry.get(
                                "time_since_delivered",
                                entry.get(b"time_since_delivered", 0),
                            )
                            try:
                                sampled_ages.append(max(0, int(raw_age)))
                            except (TypeError, ValueError):
                                continue
                        if sampled_ages:
                            max_sampled_pending_idle_ms = max(sampled_ages)
                    except Exception:
                        # Do not report a healthy consumer when pending-age
                        # inspection itself is unavailable.
                        pending_age_status = "unavailable"
                groups.append({
                    "name": group_name,
                    "consumers": int(group.get("consumers", 0) or 0),
                    "pending": pending,
                    "last_delivered_id": str(group.get("last-delivered-id", "")),
                    "pending_age_status": pending_age_status,
                    "stale_pending_sample_count": stale_pending_sample_count,
                    "max_sampled_pending_idle_ms": max_sampled_pending_idle_ms,
                })
        return {
            "status": "connected",
            "scope": "shared_broker_global",
            "stream_length": int(client.xlen(stream_name)),
            "publisher_dead_letter_length": int(client.xlen("fraudlens:events:dead")),
            "consumer_dead_letter_length": int(client.xlen("fraudlens:events:consumer-dead")),
            "consumer_groups": groups,
            "pending_messages": sum(group["pending"] for group in groups),
        }
    except Exception as exc:
        return {"status": "unavailable", "error_type": type(exc).__name__}
    finally:
        if client is not None:
            try:
                client.close()
            except Exception:
                logging.getLogger(__name__).debug("Redis diagnostics client close failed.")


def create_app(settings: Settings | None = None, feature_provider=None) -> Flask:
    cfg = settings or Settings.from_env()
    cfg.validate_production()
    if cfg.environment not in {"development", "testing", "production"}:
        raise RuntimeError("FRAUDLENS_ENV must be development, testing, or production.")
    if (
        cfg.max_upload_mb < 1
        or cfg.max_upload_rows < 1
        or cfg.max_upload_columns < 1
        or cfg.max_pending_outbox_events < 1
    ):
        raise RuntimeError("Upload and outbox limits must be positive integers.")

    ensure_project_dirs(cfg)
    app = Flask(__name__)
    app.config.update(
        SECRET_KEY=cfg.secret_key or secrets.token_urlsafe(48),
        MAX_CONTENT_LENGTH=cfg.max_upload_mb * 1024 * 1024,
        JSON_SORT_KEYS=False,
        FRAUDLENS_SETTINGS=cfg,
        FRAUDLENS_BATCH_UPLOAD_ENABLED=cfg.environment != "production",
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SECURE=cfg.environment == "production",
        SESSION_COOKIE_SAMESITE="Lax",
        PERMANENT_SESSION_LIFETIME=timedelta(minutes=30),
        REMEMBER_COOKIE_HTTPONLY=True,
        REMEMBER_COOKIE_SECURE=cfg.environment == "production",
        WTF_CSRF_TIME_LIMIT=7200,
        WTF_CSRF_SSL_STRICT=cfg.environment == "production",
    )

    oidc_values = (
        cfg.oidc_issuer,
        cfg.oidc_client_id,
        cfg.oidc_client_secret,
        cfg.oidc_redirect_uri,
    )
    oidc_client = None
    if any(oidc_values):
        if not all(oidc_values):
            raise RuntimeError(
                "OIDC requires issuer, client ID, client secret and redirect URI together."
            )
        oauth = OAuth(app)
        oidc_client = oauth.register(
            name="fraudlens",
            client_id=cfg.oidc_client_id,
            client_secret=cfg.oidc_client_secret,
            server_metadata_url=(
                f"{cfg.oidc_issuer.rstrip('/')}/.well-known/openid-configuration"
            ),
            client_kwargs={"scope": "openid profile email"},
        )
    app.extensions["fraudlens_oidc_client"] = oidc_client

    session_factory = init_database(cfg.database_url)
    if cfg.environment == "production":
        with session_factory() as session:
            role_flags = session.execute(
                text(
                    "SELECT rolsuper, rolbypassrls, rolcreaterole, rolcreatedb, "
                    "has_schema_privilege(current_user, 'public', 'CREATE'), "
                    "EXISTS ("
                    "SELECT 1 FROM pg_class c "
                    "JOIN pg_namespace n ON n.oid = c.relnamespace "
                    "WHERE n.nspname = 'public' "
                    "AND c.relname IN ('cases', 'transaction_events', 'audit_events', 'outbox_events', 'producer_access_tokens', 'consumed_event_receipts', 'model_shadow_predictions', 'transaction_label_events', 'financial_investigations', 'financial_investigation_findings', 'financial_investigation_events') "
                    "AND (c.relowner = (SELECT oid FROM pg_roles WHERE rolname = current_user) OR pg_has_role(current_user, c.relowner, 'MEMBER'))"
                    ") "
                    "FROM pg_roles WHERE rolname = current_user"
                )
            ).one()
            if any(bool(flag) for flag in role_flags):
                raise RuntimeError(
                    "The FraudLens runtime PostgreSQL role must not be SUPERUSER, BYPASSRLS, "
                    "CREATEROLE, CREATEDB, public-schema CREATE, or owner of protected tables. "
                    "Apply migrations with FRAUDLENS_MIGRATION_DATABASE_URL and run the app "
                    "with a separate DML-only role."
                )
    app.extensions["fraudlens_session_factory"] = session_factory
    if feature_provider is not None:
        active_feature_provider = feature_provider
    elif cfg.environment == "production":
        active_feature_provider = load_feature_provider(cfg.feature_provider or "")
    else:
        active_feature_provider = DevelopmentFeatureVectorProvider()
    if cfg.environment == "production" and isinstance(active_feature_provider, DevelopmentFeatureVectorProvider):
        raise RuntimeError("Development feature-vector ingestion is prohibited in production.")
    app.extensions["fraudlens_feature_provider"] = active_feature_provider
    bundle_cache: dict = {"cache_key": None, "value": None}
    shadow_bundle_cache: dict = {}

    login_manager = LoginManager()
    login_manager.login_view = "login"
    login_manager.login_message = "Sign in to access the FraudLens workspace."
    login_manager.session_protection = "strong"
    login_manager.init_app(app)

    csrf = CSRFProtect()
    csrf.init_app(app)

    limiter = Limiter(
        key_func=get_remote_address,
        app=app,
        storage_uri=cfg.rate_limit_storage_uri,
        default_limits=["300 per hour"],
        headers_enabled=True,
    )

    @login_manager.user_loader
    def load_user(user_id: str):
        try:
            numeric_id = int(user_id)
        except (TypeError, ValueError):
            return None
        with session_factory() as session:
            user = session.get(User, numeric_id)
            if user is None or not user.active or user.tenant_id is None:
                return None
            return user

    @login_manager.unauthorized_handler
    def unauthorized():
        if request.path.startswith("/api/"):
            return jsonify({"error": "Authentication required.", "code": "UNAUTHORIZED"}), 401
        return redirect(url_for("login", next=request.url))

    def get_bundle_cached():
        active = get_active_model_artifact(session_factory, cfg.environment)
        if active is not None:
            model_path = resolve_model_artifact_path(
                cfg.artifact_dir,
                active["artifact_relative_path"],
            )
            require_signature = True
        else:
            model_path = cfg.model_bundle
            require_signature = cfg.environment == "production"
        if not model_path.is_file():
            raise FileNotFoundError("Model bundle is unavailable.")
        if active is not None:
            digest = hashlib.sha256(model_path.read_bytes()).hexdigest()
            if digest != active["artifact_sha256"] or digest != active["model_version"]:
                raise ValueError("The active model artifact does not match its registered content hash.")
        artifact_stat = model_path.stat()
        manifest_path = Path(f"{model_path}.manifest.json")
        manifest_stat = manifest_path.stat() if require_signature and manifest_path.is_file() else None
        cache_key = (
            active["model_version"] if active else None,
            str(model_path.resolve()),
            artifact_stat.st_mtime_ns,
            artifact_stat.st_size,
            manifest_stat.st_mtime_ns if manifest_stat else None,
            manifest_stat.st_size if manifest_stat else None,
        )
        if bundle_cache["value"] is None or bundle_cache["cache_key"] != cache_key:
            bundle_cache["value"] = load_bundle(
                model_path,
                public_key_file=cfg.model_public_key_file,
                require_signature=require_signature,
            )
            bundle_cache["value"]["_fraudlens_model_version_id"] = (
                active["model_version"] if active else None
            )
            bundle_cache["cache_key"] = cache_key
        return bundle_cache["value"]

    def get_shadow_bundle_cached(descriptor: dict, champion_bundle: dict) -> dict:
        version = descriptor["model_version"]
        path = resolve_model_artifact_path(cfg.artifact_dir, descriptor["artifact_relative_path"])
        manifest_path = Path(f"{path}.manifest.json")
        if not path.is_file() or not manifest_path.is_file():
            raise FileNotFoundError("Registered shadow artifact or manifest is unavailable.")
        artifact_bytes = path.read_bytes()
        manifest_bytes = manifest_path.read_bytes()
        if hashlib.sha256(artifact_bytes).hexdigest() != descriptor["artifact_sha256"]:
            raise ValueError("Shadow artifact content hash does not match its registry record.")
        if hashlib.sha256(manifest_bytes).hexdigest() != descriptor["manifest_sha256"]:
            raise ValueError("Shadow manifest content hash does not match its registry record.")
        artifact_stat = path.stat()
        manifest_stat = manifest_path.stat()
        cache_key = (
            version,
            artifact_stat.st_mtime_ns,
            artifact_stat.st_size,
            manifest_stat.st_mtime_ns,
            manifest_stat.st_size,
        )
        cached = shadow_bundle_cache.get(version)
        if cached is None or cached[0] != cache_key:
            candidate = load_bundle(
                path,
                public_key_file=cfg.model_public_key_file,
                require_signature=True,
            )
            shadow_bundle_cache[version] = (cache_key, candidate)
        else:
            candidate = cached[1]
        if (
            candidate.get("feature_schema_version") != champion_bundle.get("feature_schema_version")
            or candidate.get("feature_columns") != champion_bundle.get("feature_columns")
        ):
            raise ValueError("Shadow model feature schema is incompatible with the active champion.")
        active_versions = {item["model_version"] for item in list_active_model_shadows(session_factory, cfg.environment)}
        for stale_version in set(shadow_bundle_cache) - active_versions:
            shadow_bundle_cache.pop(stale_version, None)
        return candidate

    app.extensions["fraudlens_get_bundle"] = get_bundle_cached

    @app.after_request
    def add_security_headers(response):
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
        response.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
        response.headers.setdefault(
            "Content-Security-Policy",
            "default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'; "
            "img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'",
        )
        if cfg.environment == "production":
            response.headers.setdefault("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
        return response

    @app.get("/auth/oidc/login")
    @limiter.limit("10 per minute")
    def oidc_login():
        client = app.extensions.get("fraudlens_oidc_client")
        if client is None:
            return jsonify({"error": "OIDC sign-in is not configured."}), 404
        browser_session["oidc_next"] = _safe_redirect_target(request.args.get("next"))
        nonce = secrets.token_urlsafe(32)
        return client.authorize_redirect(cfg.oidc_redirect_uri, nonce=nonce)

    @app.get("/auth/oidc/callback")
    def oidc_callback():
        client = app.extensions.get("fraudlens_oidc_client")
        if client is None:
            return jsonify({"error": "OIDC sign-in is not configured."}), 404
        try:
            token = client.authorize_access_token()
            claims = token.get("userinfo")
            if not claims:
                raise ValueError("OIDC ID token claims are unavailable.")
            issuer = claims.get("iss")
            subject = claims.get("sub")
            if issuer != cfg.oidc_issuer or not isinstance(subject, str) or not subject:
                raise ValueError("OIDC issuer or subject claim is invalid.")
            with session_factory() as session:
                user = session.scalar(
                    select(User).where(
                        User.oidc_issuer == issuer,
                        User.oidc_subject == subject,
                    )
                )
                if user is None or not user.active or user.tenant_id is None:
                    app.logger.warning("OIDC subject has no active pre-provisioned FraudLens account")
                    return render_template(
                        "login.html",
                        oidc_enabled=True,
                        auth_error="Your SSO identity is not linked to an active FraudLens account.",
                    ), 403
                next_target = browser_session.pop("oidc_next", None)
                browser_session.clear()
                login_user(user, remember=False, fresh=True)
                browser_session.permanent = True
            return redirect(next_target or url_for("dashboard"))
        except Exception:
            # Do not log token, claims, authorization code or provider error payloads.
            app.logger.warning("OIDC authorization-code sign-in failed")
            return render_template(
                "login.html",
                oidc_enabled=True,
                auth_error="Single sign-on could not be completed. Contact the workspace administrator.",
            ), 401

    @app.get("/login")
    @app.post("/login")
    @limiter.limit("5 per minute", methods=["POST"])
    def login():
        if current_user.is_authenticated:
            return redirect(url_for("dashboard"))
        if oidc_client is not None:
            if request.method == "POST":
                return render_template(
                    "login.html",
                    oidc_enabled=True,
                    auth_error="Local password sign-in is disabled while OIDC is configured.",
                ), 403
            return render_template("login.html", oidc_enabled=True)
        if request.method == "POST":
            username = request.form.get("username", "").strip().lower()[:80]
            password = request.form.get("password", "")
            with session_factory() as session:
                user = session.scalar(select(User).where(User.username == username))
                valid = user is not None and user.active and check_password_hash(user.password_hash, password)
                if valid:
                    login_user(user, remember=False, fresh=True)
                    from flask import session as browser_session
                    browser_session.permanent = True
                    return redirect(_safe_redirect_target(request.args.get("next")) or url_for("dashboard"))
            flash("Invalid username or password.", "error")
        return render_template("login.html")

    @app.post("/logout")
    @login_required
    def logout():
        logout_user()
        flash("You have been signed out.", "success")
        return redirect(url_for("login"))

    @app.get("/")
    @login_required
    @require_roles(*DASHBOARD_ROLES)
    def dashboard():
        tenant_id = current_user.tenant_id
        with tenant_session(session_factory, tenant_id) as session:
            total = session.scalar(select(func.count(Case.id)).where(Case.tenant_id == tenant_id)) or 0
            open_count = session.scalar(
                select(func.count(Case.id)).where(
                    Case.tenant_id == tenant_id,
                    Case.status.in_(["NEW", "IN_REVIEW", "ESCALATED"]),
                )
            ) or 0
            high_count = session.scalar(
                select(func.count(Case.id)).where(Case.tenant_id == tenant_id, Case.risk_tier == "HIGH")
            ) or 0
            cases = session.scalars(
                select(Case).where(Case.tenant_id == tenant_id)
                .order_by(Case.model_score.desc()).limit(50)
            ).all()
            summary = _summary(session, tenant_id)
            recent_events = session.scalars(
                select(TransactionEvent).where(TransactionEvent.tenant_id == tenant_id)
                .order_by(TransactionEvent.id.desc()).limit(20)
            ).all()
        try:
            get_bundle_cached()
            model_ready = True
        except (FileNotFoundError, ValueError, OSError):
            model_ready = False
        serialized_events = [_event_dict(event) for event in recent_events]
        latest_event_id = max((event["id"] for event in serialized_events), default=0)
        return render_template(
            "dashboard.html", cases=cases, total=total, open_count=open_count,
            high_count=high_count, summary=summary,
            recent_events=serialized_events,
            model_ready=model_ready,
            batch_upload_enabled=cfg.environment != "production",
            stream_transport="polling" if cfg.environment == "production" else "sse",
            latest_event_id=latest_event_id,
        )

    @app.route("/intelligence", methods=["GET", "POST"])
    @login_required
    @require_roles(*CASE_READ_ROLES, "ml_engineer")
    def intelligence_workspace():
        error = None
        upload_enabled = cfg.environment != "production" and current_user.role in BATCH_SCORE_ROLES
        if request.method == "POST":
            if not upload_enabled:
                return render_template(
                    "error.html",
                    code=403,
                    message="This role or deployment environment cannot import CSV investigations.",
                ), 403
            upload = request.files.get("file")
            if upload is None or not upload.filename:
                error = "Choose a CSV transaction ledger."
            elif Path(upload.filename).suffix.lower() != ".csv":
                error = "Only CSV transaction ledgers are accepted."
            else:
                try:
                    safe_filename = secure_filename(upload.filename) or "uploaded-ledger.csv"
                    frame = pd.read_csv(upload.stream, nrows=cfg.max_upload_rows + 1)
                    if len(frame) > cfg.max_upload_rows:
                        raise ValueError(
                            f"Dataset exceeds the configured limit of {cfg.max_upload_rows:,} rows."
                        )
                    if len(frame.columns) > cfg.max_upload_columns:
                        raise ValueError(
                            f"Dataset exceeds the configured limit of {cfg.max_upload_columns} columns."
                        )
                    threshold_text = request.form.get("review_threshold", "").strip()
                    review_threshold = float(threshold_text) if threshold_text else None
                    contamination = float(request.form.get("contamination", "0.02"))
                    report = analyze_transactions(
                        frame,
                        review_threshold=review_threshold,
                        contamination=contamination,
                        max_rows=cfg.max_upload_rows,
                    )
                    title = request.form.get("title", "").strip() or Path(safe_filename).stem
                    with tenant_session(session_factory, current_user.tenant_id) as session:
                        investigation = create_financial_investigation(
                            session,
                            tenant_id=current_user.tenant_id,
                            created_by_user_id=current_user.id,
                            actor=current_user.username,
                            title=title,
                            source_filename=safe_filename,
                            report=report,
                        )
                        investigation_id = investigation.id
                        session.commit()
                    flash("Investigation saved with an auditable review history.", "success")
                    return redirect(
                        url_for("intelligence_detail", investigation_id=investigation_id)
                    )
                except ValueError as exc:
                    error = str(exc)[:500]
                except (pd.errors.ParserError, pd.errors.EmptyDataError, UnicodeDecodeError):
                    error = "The uploaded file could not be parsed as a valid UTF-8 CSV ledger."
        with tenant_session(session_factory, current_user.tenant_id) as session:
            investigations = session.scalars(
                select(FinancialInvestigation)
                .where(FinancialInvestigation.tenant_id == current_user.tenant_id)
                .order_by(FinancialInvestigation.created_at.desc())
                .limit(50)
            ).all()
        return render_template(
            "intelligence.html",
            investigations=investigations,
            error=error,
            upload_enabled=upload_enabled,
        )

    @app.get("/intelligence/<string:investigation_id>")
    @login_required
    @require_roles(*CASE_READ_ROLES, "ml_engineer")
    def intelligence_detail(investigation_id: str):
        with tenant_session(session_factory, current_user.tenant_id) as session:
            investigation = session.scalar(
                select(FinancialInvestigation).where(
                    FinancialInvestigation.id == investigation_id,
                    FinancialInvestigation.tenant_id == current_user.tenant_id,
                )
            )
            if investigation is None:
                return render_template(
                    "error.html",
                    code=404,
                    message="The requested investigation was not found.",
                ), 404
            findings = session.scalars(
                select(FinancialInvestigationFinding)
                .where(
                    FinancialInvestigationFinding.investigation_id == investigation.id,
                    FinancialInvestigationFinding.tenant_id == current_user.tenant_id,
                )
                .order_by(
                    FinancialInvestigationFinding.priority_score.desc(),
                    FinancialInvestigationFinding.id.asc(),
                )
            ).all()
            events = session.scalars(
                select(FinancialInvestigationEvent)
                .where(
                    FinancialInvestigationEvent.investigation_id == investigation.id,
                    FinancialInvestigationEvent.tenant_id == current_user.tenant_id,
                )
                .order_by(FinancialInvestigationEvent.sequence.asc())
            ).all()
            chain_verified = verify_financial_investigation_chain(
                session,
                investigation=investigation,
            )
            reviewer_ids = {
                finding.reviewed_by_user_id
                for finding in findings
                if finding.reviewed_by_user_id is not None
            }
            reviewers = (
                session.scalars(select(User).where(User.id.in_(reviewer_ids))).all()
                if reviewer_ids else []
            )
            reviewer_names = {user.id: user.username for user in reviewers}
            return render_template(
                "intelligence_detail.html",
                investigation=investigation,
                report=investigation.report,
                findings=findings,
                events=events,
                chain_verified=chain_verified,
                reviewer_names=reviewer_names,
                can_review=current_user.role in CASE_REVIEW_ROLES,
                review_statuses=[
                    "IN_REVIEW",
                    "NEEDS_MORE_INFO",
                    "ESCALATED",
                    "SUPPORTED_PATTERN",
                    "NOT_SUPPORTED",
                ],
            )

    @app.post("/intelligence/<string:investigation_id>/findings/<int:finding_id>/review")
    @login_required
    @require_roles(*CASE_REVIEW_ROLES)
    def review_intelligence_finding(investigation_id: str, finding_id: int):
        status = request.form.get("status", "").strip().upper()
        rationale = request.form.get("rationale", "").strip()[:2000]
        review_statuses = {
            "IN_REVIEW",
            "NEEDS_MORE_INFO",
            "ESCALATED",
            "SUPPORTED_PATTERN",
            "NOT_SUPPORTED",
        }
        if status not in review_statuses:
            flash("Invalid finding disposition.", "error")
            return redirect(url_for("intelligence_detail", investigation_id=investigation_id))
        final_disposition = status in {"SUPPORTED_PATTERN", "NOT_SUPPORTED"}
        if len(rationale) < (20 if final_disposition else 10):
            flash("Provide a meaningful rationale before saving this review.", "error")
            return redirect(url_for("intelligence_detail", investigation_id=investigation_id))
        if final_disposition and current_user.role not in {"senior_investigator", "security_admin"}:
            flash(
                "Final pattern dispositions require a senior investigator or security administrator.",
                "error",
            )
            return redirect(url_for("intelligence_detail", investigation_id=investigation_id))

        with tenant_session(session_factory, current_user.tenant_id) as session:
            investigation = session.scalar(
                select(FinancialInvestigation).where(
                    FinancialInvestigation.id == investigation_id,
                    FinancialInvestigation.tenant_id == current_user.tenant_id,
                ).with_for_update()
            )
            if investigation is None:
                return render_template(
                    "error.html",
                    code=404,
                    message="The requested investigation was not found.",
                ), 404
            finding = session.scalar(
                select(FinancialInvestigationFinding).where(
                    FinancialInvestigationFinding.id == finding_id,
                    FinancialInvestigationFinding.investigation_id == investigation.id,
                    FinancialInvestigationFinding.tenant_id == current_user.tenant_id,
                )
            )
            if finding is None:
                return render_template(
                    "error.html",
                    code=404,
                    message="The requested finding was not found in this investigation.",
                ), 404
            previous_status = finding.status
            if previous_status in {"SUPPORTED_PATTERN", "NOT_SUPPORTED"}:
                flash(
                    "Final pattern dispositions are terminal. A correction must be recorded as a separate investigation event by the institution's review process.",
                    "error",
                )
                return redirect(
                    url_for("intelligence_detail", investigation_id=investigation_id)
                )
            if previous_status == status:
                flash("The finding already has that disposition.", "warning")
                return redirect(
                    url_for("intelligence_detail", investigation_id=investigation_id)
                )
            append_financial_investigation_event(
                session,
                investigation_id=investigation.id,
                tenant_id=current_user.tenant_id,
                actor_user_id=current_user.id,
                actor=current_user.username,
                action="FINDING_DISPOSITION_CHANGED",
                details={
                    "finding_key": finding.finding_key,
                    "finding_code": finding.code,
                    "previous_status": previous_status,
                    "status": status,
                    "rationale": rationale,
                },
            )
            finding.status = status
            finding.review_rationale = rationale
            finding.reviewed_by_user_id = current_user.id
            finding.reviewed_at = datetime.now(UTC)
            finding.updated_at = datetime.now(UTC)
            session.commit()
        flash("Finding disposition and rationale recorded in the investigation history.", "success")
        return redirect(url_for("intelligence_detail", investigation_id=investigation_id))

    @app.get("/intelligence/demo-data.csv")
    @login_required
    @require_roles(*BATCH_SCORE_ROLES)
    def intelligence_demo_data():
        frame = generate_demo_transactions()
        output = BytesIO(frame.to_csv(index=False).encode("utf-8"))
        output.seek(0)
        return send_file(
            output,
            mimetype="text/csv",
            as_attachment=True,
            download_name="fraudlens_synthetic_financial_flows.csv",
            max_age=0,
        )

    @app.get("/model-monitoring")
    @login_required
    @require_roles("platform_ml_engineer", "platform_security_admin")
    def model_monitoring_dashboard():
        """Render the tenant-scoped model monitoring workspace for platform operators."""
        return render_template("model_monitoring.html")

    @app.get("/health")
    @app.get("/api/health")
    def health():
        """Public liveness probe; deliberately reveals no model or database details."""
        return jsonify({"status": "ok"})

    @app.get("/ready")
    @app.get("/api/ready")
    def readiness():
        database_ready = False
        model_ready = False
        try:
            with session_factory() as session:
                session.execute(text("SELECT 1"))
            database_ready = True
        except Exception:
            app.logger.exception("Readiness database check failed")
        try:
            get_bundle_cached()
            model_ready = True
        except Exception:
            app.logger.exception("Readiness model verification failed")
        ready = database_ready and model_ready
        return jsonify({"status": "ready" if ready else "not_ready"}), 200 if ready else 503


    @app.get("/api/models")
    @login_required
    @require_roles("platform_ml_engineer", "platform_security_admin")
    def model_registry_list():
        versions = list_model_versions(session_factory)
        deployment = get_active_model_deployment(session_factory, cfg.environment)
        events = list_governance_events(session_factory, limit=50)
        shadows = list_active_model_shadows(session_factory, cfg.environment)
        integrity = verify_model_governance_chain(session_factory)
        return jsonify({
            "versions": versions,
            "deployment": deployment,
            "shadow_assignments": shadows,
            "recent_events": events,
            "governance_chain": integrity,
        })

    @app.post("/api/models/register")
    @login_required
    @require_roles("platform_ml_engineer")
    @limiter.limit("10 per hour")
    def model_registry_register():
        if cfg.model_public_key_file is None or not cfg.model_public_key_file.is_file():
            return jsonify({"error": "Model artifact verification is not configured."}), 503
        bundle_file = request.files.get("bundle")
        manifest_file = request.files.get("manifest")
        if (
            bundle_file is None
            or manifest_file is None
            or bundle_file.filename != "model_bundle.joblib"
            or manifest_file.filename != "model_bundle.joblib.manifest.json"
        ):
            return jsonify({"error": "Upload the signed model bundle and its detached manifest."}), 400
        bundle_bytes = bundle_file.stream.read(25 * 1024 * 1024 + 1)
        manifest_bytes = manifest_file.stream.read(16 * 1024 + 1)
        try:
            result = register_signed_model_bundle(
                session_factory,
                cfg.artifact_dir,
                bundle_bytes=bundle_bytes,
                manifest_bytes=manifest_bytes,
                public_key_file=cfg.model_public_key_file,
                actor_user_id=current_user.id,
                rationale=request.form.get("rationale", ""),
            )
        except ModelRegistryPermissionError as exc:
            return jsonify({"error": str(exc)}), 403
        except ModelRegistryConflictError as exc:
            return jsonify({"error": str(exc)}), 409
        except (ModelRegistryError, ValueError) as exc:
            return jsonify({"error": str(exc)}), 400
        except OSError:
            app.logger.exception("Model artifact registration storage failed")
            return jsonify({"error": "Model artifact registration could not be completed."}), 500
        return jsonify(result), 201

    @app.post("/api/models/<model_version>/approve")
    @login_required
    @require_roles("platform_security_admin")
    def model_registry_approve(model_version: str):
        try:
            result = approve_model_version(
                session_factory,
                model_version,
                actor_user_id=current_user.id,
                rationale=(request.get_json(silent=True) or {}).get("rationale", ""),
            )
        except ModelRegistryPermissionError as exc:
            return jsonify({"error": str(exc)}), 403
        except ModelRegistryNotFoundError as exc:
            return jsonify({"error": str(exc)}), 404
        except ModelRegistryConflictError as exc:
            return jsonify({"error": str(exc)}), 409
        except ModelRegistryError as exc:
            return jsonify({"error": str(exc)}), 400
        return jsonify(result)

    @app.post("/api/models/<model_version>/reject")
    @login_required
    @require_roles("platform_security_admin")
    def model_registry_reject(model_version: str):
        try:
            result = reject_model_version(
                session_factory,
                model_version,
                actor_user_id=current_user.id,
                rationale=(request.get_json(silent=True) or {}).get("rationale", ""),
            )
        except ModelRegistryPermissionError as exc:
            return jsonify({"error": str(exc)}), 403
        except ModelRegistryNotFoundError as exc:
            return jsonify({"error": str(exc)}), 404
        except ModelRegistryConflictError as exc:
            return jsonify({"error": str(exc)}), 409
        except ModelRegistryError as exc:
            return jsonify({"error": str(exc)}), 400
        return jsonify(result)

    @app.post("/api/models/<model_version>/promote")
    @login_required
    @require_roles("platform_security_admin")
    def model_registry_promote(model_version: str):
        try:
            result = deploy_approved_model(
                session_factory,
                model_version,
                environment=cfg.environment,
                actor_user_id=current_user.id,
                rationale=(request.get_json(silent=True) or {}).get("rationale", ""),
                action="PROMOTE",
            )
        except ModelRegistryPermissionError as exc:
            return jsonify({"error": str(exc)}), 403
        except ModelRegistryNotFoundError as exc:
            return jsonify({"error": str(exc)}), 404
        except ModelRegistryConflictError as exc:
            return jsonify({"error": str(exc)}), 409
        except ModelRegistryError as exc:
            return jsonify({"error": str(exc)}), 400
        return jsonify(result)

    @app.post("/api/models/rollback")
    @login_required
    @require_roles("platform_security_admin")
    def model_registry_rollback():
        body = request.get_json(silent=True) or {}
        try:
            result = deploy_approved_model(
                session_factory,
                body.get("model_version", ""),
                environment=cfg.environment,
                actor_user_id=current_user.id,
                rationale=body.get("rationale", ""),
                action="ROLLBACK",
            )
        except ModelRegistryPermissionError as exc:
            return jsonify({"error": str(exc)}), 403
        except ModelRegistryNotFoundError as exc:
            return jsonify({"error": str(exc)}), 404
        except ModelRegistryConflictError as exc:
            return jsonify({"error": str(exc)}), 409
        except ModelRegistryError as exc:
            return jsonify({"error": str(exc)}), 400
        return jsonify(result)


    @app.post("/api/models/<model_version>/shadow/start")
    @login_required
    @require_roles("platform_security_admin")
    @limiter.limit("10 per hour")
    def model_shadow_start(model_version: str):
        if cfg.model_public_key_file is None or not cfg.model_public_key_file.is_file():
            return jsonify({"error": "Model artifact verification is not configured."}), 503
        try:
            descriptor = describe_model_version(session_factory, model_version)
            champion = get_bundle_cached()
            # Verify the challenger signature, content hashes and feature contract before assignment.
            get_shadow_bundle_cached(descriptor, champion)
            result = start_model_shadow(
                session_factory,
                model_version,
                environment=cfg.environment,
                actor_user_id=current_user.id,
                rationale=(request.get_json(silent=True) or {}).get("rationale", ""),
            )
        except ModelRegistryPermissionError as exc:
            return jsonify({"error": str(exc)}), 403
        except ModelRegistryNotFoundError as exc:
            return jsonify({"error": str(exc)}), 404
        except ModelRegistryConflictError as exc:
            return jsonify({"error": str(exc)}), 409
        except (ModelRegistryError, ValueError) as exc:
            return jsonify({"error": str(exc)}), 400
        except OSError:
            app.logger.exception("Shadow model artifact verification failed")
            return jsonify({"error": "The signed shadow model artifact is unavailable."}), 503
        return jsonify(result), 201

    @app.post("/api/models/<model_version>/shadow/stop")
    @login_required
    @require_roles("platform_security_admin")
    def model_shadow_stop(model_version: str):
        try:
            result = stop_model_shadow(
                session_factory,
                model_version,
                environment=cfg.environment,
                actor_user_id=current_user.id,
                rationale=(request.get_json(silent=True) or {}).get("rationale", ""),
            )
        except ModelRegistryPermissionError as exc:
            return jsonify({"error": str(exc)}), 403
        except ModelRegistryNotFoundError as exc:
            return jsonify({"error": str(exc)}), 404
        except ModelRegistryConflictError as exc:
            return jsonify({"error": str(exc)}), 409
        except ModelRegistryError as exc:
            return jsonify({"error": str(exc)}), 400
        return jsonify(result)

    @app.get("/api/models/evaluation")
    @login_required
    @require_roles("platform_ml_engineer", "platform_security_admin")
    def model_evaluation():
        try:
            window_days = int(request.args.get("window_days", "90"))
            maturation_hours = int(request.args.get("maturation_hours", "24"))
            result = evaluate_delayed_label_performance(
                session_factory,
                tenant_id=current_user.tenant_id,
                environment=cfg.environment,
                window_days=window_days,
                maturation_hours=maturation_hours,
            )
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400
        return jsonify(result)

    @app.get("/api/models/monitoring/delayed-label-drift")
    @login_required
    @require_roles("platform_ml_engineer", "platform_security_admin")
    @limiter.limit("10 per hour")
    def model_matured_label_drift():
        try:
            result = evaluate_matured_label_drift(
                session_factory,
                tenant_id=current_user.tenant_id,
                environment=cfg.environment,
                cohort_count=int(request.args.get("cohort_count", "8")),
                cohort_days=int(request.args.get("cohort_days", "7")),
                maturation_hours=int(request.args.get("maturation_hours", "24")),
            )
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400
        return jsonify(result)

    @app.get("/api/models/monitoring/runs")
    @login_required
    @require_roles("platform_ml_engineer", "platform_security_admin")
    @limiter.limit("30 per hour")
    def model_monitoring_runs():
        try:
            result = list_matured_label_monitoring_runs(
                session_factory,
                tenant_id=current_user.tenant_id,
                limit=int(request.args.get("limit", "20")),
            )
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400
        return jsonify({"runs": result})

    @app.get("/api/models/monitoring/runs/<run_id>")
    @login_required
    @require_roles("platform_ml_engineer", "platform_security_admin")
    @limiter.limit("30 per hour")
    def model_monitoring_run_detail(run_id: str):
        try:
            result = get_matured_label_monitoring_run(
                session_factory,
                tenant_id=current_user.tenant_id,
                run_id=run_id,
            )
        except ValueError as exc:
            code = 404 if "not found" in str(exc).lower() else 400
            return jsonify({"error": str(exc)}), code
        return jsonify(result), (200 if result["integrity_valid"] else 409)

    @app.get("/api/models/monitoring/alerts")
    @login_required
    @require_roles("platform_ml_engineer", "platform_security_admin")
    @limiter.limit("30 per hour")
    def model_monitoring_alerts():
        try:
            result = list_matured_label_monitoring_alerts(
                session_factory,
                tenant_id=current_user.tenant_id,
                status=request.args.get("status"),
                limit=int(request.args.get("limit", "100")),
            )
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400
        return jsonify({"alerts": result})

    @app.get("/api/models/monitoring/alerts/<int:alert_id>/events")
    @login_required
    @require_roles("platform_ml_engineer", "platform_security_admin")
    @limiter.limit("30 per hour")
    def model_monitoring_alert_events(alert_id: int):
        try:
            result = list_matured_label_monitoring_alert_events(
                session_factory,
                tenant_id=current_user.tenant_id,
                alert_id=alert_id,
            )
        except ValueError as exc:
            code = 404 if "not found" in str(exc).lower() else 400
            return jsonify({"error": str(exc)}), code
        return jsonify({"events": result})

    @app.post("/api/models/monitoring/alerts/<int:alert_id>/acknowledge")
    @login_required
    @require_roles("platform_ml_engineer", "platform_security_admin")
    @limiter.limit("20 per hour")
    def model_monitoring_alert_acknowledge(alert_id: int):
        body = request.get_json(silent=True) or {}
        try:
            result = transition_matured_label_monitoring_alert(
                session_factory,
                tenant_id=current_user.tenant_id,
                alert_id=alert_id,
                actor_user_id=current_user.id,
                action="ACKNOWLEDGED",
                rationale=body.get("rationale", ""),
            )
        except ValueError as exc:
            message = str(exc)
            code = 404 if "not found" in message.lower() else 409 if "must be" in message.lower() else 400
            return jsonify({"error": message}), code
        return jsonify({"alert": result})

    @app.post("/api/models/monitoring/alerts/<int:alert_id>/resolve")
    @login_required
    @require_roles("platform_ml_engineer", "platform_security_admin")
    @limiter.limit("20 per hour")
    def model_monitoring_alert_resolve(alert_id: int):
        body = request.get_json(silent=True) or {}
        try:
            result = transition_matured_label_monitoring_alert(
                session_factory,
                tenant_id=current_user.tenant_id,
                alert_id=alert_id,
                actor_user_id=current_user.id,
                action="RESOLVED",
                rationale=body.get("rationale", ""),
            )
        except ValueError as exc:
            message = str(exc)
            code = 404 if "not found" in message.lower() else 409 if "must be" in message.lower() else 400
            return jsonify({"error": message}), code
        return jsonify({"alert": result})

    @app.post("/api/models/<model_version>/evaluation/evidence")
    @login_required
    @require_roles("platform_ml_engineer")
    @limiter.limit("5 per hour")
    def model_evaluation_evidence(model_version: str):
        body = request.get_json(silent=True) or {}
        try:
            result = record_model_promotion_evidence(
                session_factory,
                model_version,
                environment=cfg.environment,
                actor_user_id=current_user.id,
                rationale=body.get("rationale", ""),
                window_days=int(body.get("window_days", 90)),
                maturation_hours=int(body.get("maturation_hours", 24)),
            )
        except ModelRegistryPermissionError as exc:
            return jsonify({"error": str(exc)}), 403
        except ModelRegistryNotFoundError as exc:
            return jsonify({"error": str(exc)}), 404
        except ModelRegistryConflictError as exc:
            return jsonify({"error": str(exc)}), 409
        except (ModelRegistryError, ValueError) as exc:
            return jsonify({"error": str(exc)}), 400
        return jsonify(result), 201

    @app.get("/api/ops/summary")
    @login_required
    @require_roles("security_admin", "platform_security_admin")
    def operations_summary():
        tenant_id = current_user.tenant_id
        now = datetime.now(UTC)
        with tenant_session(session_factory, tenant_id) as session:
            pending = session.scalar(
                select(func.count(OutboxEvent.id)).where(
                    OutboxEvent.tenant_id == tenant_id,
                    OutboxEvent.status == "pending",
                )
            ) or 0
            processing = session.scalar(
                select(func.count(OutboxEvent.id)).where(
                    OutboxEvent.tenant_id == tenant_id,
                    OutboxEvent.status == "processing",
                )
            ) or 0
            dead = session.scalar(
                select(func.count(OutboxEvent.id)).where(
                    OutboxEvent.tenant_id == tenant_id,
                    OutboxEvent.status == "dead",
                )
            ) or 0
            oldest = session.scalar(
                select(func.min(OutboxEvent.created_at)).where(
                    OutboxEvent.tenant_id == tenant_id,
                    OutboxEvent.status.in_(("pending", "processing")),
                )
            )
            receipts = session.scalar(
                select(func.count(ConsumedEventReceipt.id)).where(
                    ConsumedEventReceipt.tenant_id == tenant_id,
                )
            ) or 0
        oldest_age_seconds = None
        if oldest is not None:
            oldest_utc = oldest.replace(tzinfo=UTC) if oldest.tzinfo is None else oldest.astimezone(UTC)
            oldest_age_seconds = max(0.0, (now - oldest_utc).total_seconds())
        backlog = int(pending) + int(processing)
        backpressured = backlog >= cfg.max_pending_outbox_events
        broker = _broker_metrics(cfg.broker_url)
        alerts = []
        if backpressured:
            alerts.append("OUTBOX_BACKPRESSURE")
        if dead:
            alerts.append("OUTBOX_DEAD_LETTERS_PRESENT")
        if broker["status"] == "unavailable":
            alerts.append("BROKER_UNAVAILABLE")
        if broker.get("publisher_dead_letter_length", 0):
            alerts.append("PUBLISHER_DLQ_NOT_EMPTY")
        if broker.get("consumer_dead_letter_length", 0):
            alerts.append("CONSUMER_DLQ_NOT_EMPTY")
        for group in broker.get("consumer_groups", []):
            if group.get("pending_age_status") == "unavailable" and group.get("pending", 0):
                alerts.append("CONSUMER_PENDING_AGE_UNAVAILABLE")
            elif group.get("stale_pending_sample_count", 0):
                alerts.append("CONSUMER_MESSAGES_STALLED")
        # Preserve order while avoiding duplicate alert codes from multiple groups.
        alerts = list(dict.fromkeys(alerts))
        degraded = bool(alerts)
        return jsonify({
            "status": "degraded" if degraded else "healthy",
            "alerts": alerts,
            "tenant_id": tenant_id,
            "outbox": {
                "pending": int(pending),
                "processing": int(processing),
                "dead": int(dead),
                "backlog": backlog,
                "limit": cfg.max_pending_outbox_events,
                "backpressured": backpressured,
                "oldest_unpublished_age_seconds": oldest_age_seconds,
            },
            "consumer_receipts": int(receipts),
            "broker": broker,
            "sampled_at": now.isoformat(),
        })

    @app.post("/oauth/token")
    @csrf.exempt
    @limiter.limit("20 per minute")
    def oauth_token():
        """OAuth2 client_credentials grant for scoped, short-lived producer access."""
        if request.mimetype != "application/x-www-form-urlencoded":
            return jsonify({"error": "unsupported_media_type"}), 415
        authorization = request.authorization
        if authorization is None or (authorization.type or "").lower() != "basic":
            response = jsonify({"error": "invalid_client"})
            response.status_code = 401
            response.headers["WWW-Authenticate"] = 'Basic realm="FraudLens OAuth2"'
            response.headers["Cache-Control"] = "no-store"
            response.headers["Pragma"] = "no-cache"
            return response
        if request.form.get("grant_type") != "client_credentials":
            response = jsonify({"error": "unsupported_grant_type"})
            response.status_code = 400
            response.headers["Cache-Control"] = "no-store"
            response.headers["Pragma"] = "no-cache"
            return response

        client_id = authorization.username or ""
        client_secret = authorization.password or ""
        session_factory = app.extensions["fraudlens_session_factory"]
        if authenticate_producer_client(session_factory, client_id, client_secret) is None:
            response = jsonify({"error": "invalid_client"})
            response.status_code = 401
            response.headers["WWW-Authenticate"] = 'Basic realm="FraudLens OAuth2"'
            response.headers["Cache-Control"] = "no-store"
            response.headers["Pragma"] = "no-cache"
            return response

        requested_scope = request.form.get("scope", "transactions:write")
        scopes = requested_scope.split()
        try:
            token = issue_producer_access_token(
                session_factory,
                client_id=client_id,
                client_secret=client_secret,
                requested_scopes=scopes,
                lifetime_seconds=900,
            )
        except ValueError:
            response = jsonify({"error": "invalid_scope"})
            response.status_code = 400
            response.headers["Cache-Control"] = "no-store"
            response.headers["Pragma"] = "no-cache"
            return response
        if token is None:
            response = jsonify({"error": "invalid_client"})
            response.status_code = 401
            response.headers["WWW-Authenticate"] = 'Basic realm="FraudLens OAuth2"'
            response.headers["Cache-Control"] = "no-store"
            response.headers["Pragma"] = "no-cache"
            return response
        response = jsonify(token)
        response.status_code = 200
        response.headers["Cache-Control"] = "no-store"
        response.headers["Pragma"] = "no-cache"
        return response

    @app.post("/oauth/revoke")
    @csrf.exempt
    @limiter.limit("20 per minute")
    def oauth_revoke():
        """RFC 7009-style client-authenticated access-token revocation."""
        if request.mimetype != "application/x-www-form-urlencoded":
            return jsonify({"error": "unsupported_media_type"}), 415
        authorization = request.authorization
        if authorization is None or (authorization.type or "").lower() != "basic":
            response = jsonify({"error": "invalid_client"})
            response.status_code = 401
            response.headers["WWW-Authenticate"] = 'Basic realm="FraudLens OAuth2"'
            response.headers["Cache-Control"] = "no-store"
            return response
        client_id = authorization.username or ""
        client_secret = authorization.password or ""
        session_factory = app.extensions["fraudlens_session_factory"]
        if authenticate_producer_client(session_factory, client_id, client_secret) is None:
            response = jsonify({"error": "invalid_client"})
            response.status_code = 401
            response.headers["WWW-Authenticate"] = 'Basic realm="FraudLens OAuth2"'
            response.headers["Cache-Control"] = "no-store"
            return response
        revoke_producer_access_token(
            session_factory,
            client_id=client_id,
            client_secret=client_secret,
            access_token=request.form.get("token", ""),
        )
        # RFC 7009 returns success for unknown tokens to avoid disclosing token state.
        response = Response(status=200)
        response.headers["Cache-Control"] = "no-store"
        response.headers["Pragma"] = "no-cache"
        return response

    @app.post("/api/transactions")
    @csrf.exempt
    @require_producer
    @limiter.limit("60 per minute", key_func=producer_rate_limit_key)
    def ingest_transaction():
        if request.content_length is not None and request.content_length > API_BODY_LIMIT:
            return jsonify({"error": "Request body exceeds the API limit.", "code": "PAYLOAD_TOO_LARGE"}), 413
        if not request.is_json:
            return jsonify({"error": "Content-Type must be application/json.", "code": "UNSUPPORTED_MEDIA_TYPE"}), 415
        raw_body = request.get_data(cache=True)
        if len(raw_body) > API_BODY_LIMIT:
            return jsonify({"error": "Request body exceeds the API limit.", "code": "PAYLOAD_TOO_LARGE"}), 413
        try:
            body = json.loads(raw_body)
        except (json.JSONDecodeError, UnicodeDecodeError):
            return jsonify({"error": "Request body is not valid JSON.", "code": "INVALID_JSON"}), 400
        try:
            with tenant_session(session_factory, g.producer["tenant_id"]) as session:
                pending_outbox = session.scalar(
                    select(func.count(OutboxEvent.id)).where(
                        OutboxEvent.tenant_id == g.producer["tenant_id"],
                        OutboxEvent.status.in_(("pending", "processing")),
                    )
                ) or 0
        except Exception:
            app.logger.exception("Outbox backlog check failed for producer %s", g.producer["public_id"])
            response = jsonify({
                "error": "Queue capacity could not be verified.",
                "code": "QUEUE_STATE_UNAVAILABLE",
            })
            response.headers["Retry-After"] = "5"
            return response, 503
        if pending_outbox >= cfg.max_pending_outbox_events:
            response = jsonify({
                "error": "Ingestion is temporarily paused while the durable event queue drains.",
                "code": "BACKPRESSURE",
            })
            response.headers["Retry-After"] = "5"
            return response, 503

        try:
            bundle = get_bundle_cached()
        except (FileNotFoundError, ValueError, OSError):
            app.logger.exception("Scoring model is unavailable or failed integrity verification")
            return jsonify({"error": "Scoring model is not ready.", "code": "MODEL_NOT_READY"}), 503

        try:
            client_reference, event_time, schema_version, facts, scenario = validate_transaction_envelope(body)
            expected_schema = bundle.get("feature_schema_version")
            if not expected_schema or schema_version != expected_schema:
                raise TransactionValidationError("Transaction schema version does not match the model feature schema.")
            provider = app.extensions["fraudlens_feature_provider"]
            if cfg.environment == "production":
                # Producers submit only an event reference. The installed adapter must
                # independently fetch canonical facts from trusted issuer/processor systems.
                if facts:
                    raise TransactionValidationError(
                        "Producer-supplied facts/features are disabled in production."
                    )
                derived = provider.build_features(
                    tenant_id=g.producer["tenant_id"],
                    producer_id=g.producer["public_id"],
                    transaction_id=client_reference,
                    facts=None,
                    event_time=event_time,
                    schema_version=schema_version,
                )
            else:
                derived = provider.build_features(
                    tenant_id=g.producer["tenant_id"],
                    producer_id=g.producer["public_id"],
                    transaction_id=client_reference,
                    facts=facts,
                    event_time=event_time,
                    schema_version=schema_version,
                )
            features, provenance = validate_provider_result(
                derived,
                bundle["feature_columns"],
                require_provenance=cfg.environment == "production",
            )
        except (TransactionValidationError, FeatureProviderError, ValueError):
            return jsonify({"error": "Transaction does not match the approved ingestion contract.", "code": "INVALID_TRANSACTION"}), 400
        except Exception:
            app.logger.exception("Trusted feature provider failed for producer %s", g.producer["public_id"])
            return jsonify({"error": "Feature enrichment is unavailable.", "code": "FEATURE_PROVIDER_UNAVAILABLE"}), 503

        try:
            transaction_ref = scoped_transaction_reference(
                g.producer["tenant_id"], g.producer["public_id"], client_reference
            )
            scored = score_transaction(features, bundle)
            champion_version = bundle.get("_fraudlens_model_version_id")
            shadow_predictions = []
            shadow_descriptors = list_active_model_shadows(session_factory, cfg.environment, limit=3)
            for descriptor in shadow_descriptors:
                try:
                    shadow_bundle = get_shadow_bundle_cached(descriptor, bundle)
                    shadow_score = score_transaction(features, shadow_bundle)
                    shadow_predictions.append({
                        "model_version_id": descriptor["model_version"],
                        "prediction_status": "SCORED",
                        "model_score": shadow_score["model_score"],
                        "score_kind": shadow_score["score_kind"],
                        "decision_threshold": shadow_score["decision_threshold"],
                        "risk_tier": shadow_score["risk_tier"],
                    })
                except Exception as exc:
                    app.logger.warning(
                        "Shadow scoring failed for model %s (%s)",
                        descriptor["model_version"],
                        type(exc).__name__,
                    )
                    shadow_predictions.append({
                        "model_version_id": descriptor["model_version"],
                        "prediction_status": "ERROR",
                        "score_kind": "uncalibrated_model_score",
                        "error_code": type(exc).__name__,
                    })
            with tenant_session(session_factory, g.producer["tenant_id"]) as session:
                # Re-check capacity under a tenant-row lock. On PostgreSQL this
                # serializes concurrent producers for one tenant until the event
                # and outbox row are committed by record_realtime_transaction().
                locked_tenant_id = session.scalar(
                    select(Tenant.id)
                    .where(Tenant.id == g.producer["tenant_id"])
                    .with_for_update()
                )
                if locked_tenant_id is None:
                    raise RuntimeError("Authenticated producer tenant is no longer available.")
                pending_outbox = session.scalar(
                    select(func.count(OutboxEvent.id)).where(
                        OutboxEvent.tenant_id == locked_tenant_id,
                        OutboxEvent.status.in_(("pending", "processing")),
                    )
                ) or 0
                if pending_outbox >= cfg.max_pending_outbox_events:
                    response = jsonify({
                        "error": "Ingestion is temporarily paused while the durable event queue drains.",
                        "code": "BACKPRESSURE",
                    })
                    response.headers["Retry-After"] = "5"
                    return response, 503
                event_record, case = record_realtime_transaction(
                    session,
                    transaction_ref=transaction_ref,
                    scored_row=scored,
                    source=g.producer["name"],
                    scenario=scenario,
                    tenant_id=locked_tenant_id,
                    producer_id=g.producer["public_id"],
                    event_time=event_time,
                    schema_version=schema_version,
                    provenance=provenance,
                    model_version_id=champion_version,
                    shadow_predictions=shadow_predictions,
                )
        except DuplicateTransactionError:
            return jsonify({"error": "Transaction reference has already been processed for this producer.", "code": "DUPLICATE_TRANSACTION"}), 409
        except Exception:
            app.logger.exception("Transaction scoring or persistence failed")
            return jsonify({"error": "Transaction could not be processed.", "code": "SCORING_FAILED"}), 500

        return jsonify({
            "transaction_id": client_reference,
            "risk_tier": event_record.risk_tier,
            "case_created": case is not None,
            "case_id": case.id if case else None,
            "message": "Scored and routed for human review." if case else "Scored; no investigation case opened.",
        }), 201

    @app.get("/api/realtime/summary")
    @login_required
    @require_roles(*DASHBOARD_ROLES)
    def realtime_summary():
        with tenant_session(session_factory, current_user.tenant_id) as session:
            return jsonify(_summary(session, current_user.tenant_id))

    @app.get("/api/realtime/events")
    @login_required
    @require_roles(*DASHBOARD_ROLES)
    def recent_realtime_events():
        try:
            after_id = max(0, int(request.args.get("after", "0")))
            limit = min(max(1, int(request.args.get("limit", "50"))), 200)
        except ValueError:
            return jsonify({"error": "after and limit must be integers."}), 400
        with tenant_session(session_factory, current_user.tenant_id) as session:
            events = session.scalars(
                select(TransactionEvent)
                .where(TransactionEvent.tenant_id == current_user.tenant_id, TransactionEvent.id > after_id)
                .order_by(TransactionEvent.id.asc())
                .limit(limit)
            ).all()
            return jsonify({"events": [_event_dict(event) for event in events]})

    @app.get("/api/stream")
    @login_required
    @require_roles(*DASHBOARD_ROLES)
    def event_stream():
        if cfg.environment == "production":
            response = jsonify({
                "error": "Server-Sent Events are disabled in production; use the bounded polling feed.",
                "code": "STREAM_TRANSPORT_DISABLED",
            })
            response.headers["Retry-After"] = "60"
            return response, 503
        tenant_id = current_user.tenant_id
        last_event_id = request.headers.get("Last-Event-ID")
        try:
            initial_cursor = max(
                0, int(last_event_id if last_event_id is not None else request.args.get("after", "0"))
            )
        except ValueError:
            initial_cursor = 0
        if last_event_id is None and "after" not in request.args:
            with tenant_session(session_factory, tenant_id) as session:
                initial_cursor = session.scalar(
                    select(func.max(TransactionEvent.id)).where(TransactionEvent.tenant_id == tenant_id)
                ) or 0

        @stream_with_context
        def generate():
            cursor = initial_cursor
            while True:
                with tenant_session(session_factory, tenant_id) as session:
                    events = session.scalars(
                        select(TransactionEvent)
                        .where(TransactionEvent.tenant_id == tenant_id, TransactionEvent.id > cursor)
                        .order_by(TransactionEvent.id.asc())
                        .limit(100)
                    ).all()
                    summary = _summary(session, tenant_id)
                    for event_record in events:
                        cursor = max(cursor, event_record.id)
                        yield f"id: {event_record.id}\nevent: transaction\ndata: {json.dumps(_event_dict(event_record))}\n\n"
                yield f"event: summary\ndata: {json.dumps(summary)}\n\n"
                yield ": heartbeat\n\n"
                time.sleep(1.0)

        return Response(
            generate(),
            mimetype="text/event-stream",
            headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no", "Connection": "keep-alive"},
        )

    @app.get("/cases/<int:case_id>")
    @login_required
    @require_roles(*CASE_READ_ROLES)
    def case_detail(case_id: int):
        with tenant_session(session_factory, current_user.tenant_id) as session:
            case = session.scalar(
                select(Case).where(Case.id == case_id, Case.tenant_id == current_user.tenant_id)
            )
            if case is None:
                flash("Case not found.", "error")
                return redirect(url_for("dashboard"))
            events = session.scalars(
                select(AuditEvent).where(AuditEvent.case_id == case.id).order_by(AuditEvent.id.asc())
            ).all()
            explanation_rows = []
            explanation_error = None
            try:
                bundle = get_bundle_cached()
                model = bundle["models"][case.model_name]
                features = bundle["feature_columns"]
                feature_values = {name: case.payload[name] for name in features}
                transaction = pd.DataFrame([feature_values], columns=features)
                explanations = explain_with_shap(
                    model, case.model_name, transaction, background=bundle.get("background_features")
                )
                explanation_rows = explanations.head(8).to_dict("records")
            except Exception:
                app.logger.exception("Case explanation generation failed for case %s", case_id)
                explanation_error = "Explanation unavailable. The failure was recorded in server logs."
            return render_template(
                "case_detail.html", case=case, events=events, statuses=sorted(ALLOWED_STATUSES),
                explanations=explanation_rows, explanation_error=explanation_error,
            )

    @app.post("/cases/<int:case_id>/review")
    @login_required
    @require_roles(*CASE_REVIEW_ROLES)
    def review_case(case_id: int):
        status = request.form.get("status", "").strip().upper()
        notes = request.form.get("notes", "").strip()[:5000]
        if status not in ALLOWED_STATUSES:
            flash("Invalid case status.", "error")
            return redirect(url_for("case_detail", case_id=case_id))
        final_outcome = status in {"CONFIRMED_FRAUD", "FALSE_POSITIVE"}
        if final_outcome and current_user.role not in {"senior_investigator", "security_admin"}:
            flash("Final fraud outcomes require a senior investigator or security administrator.", "error")
            return redirect(url_for("case_detail", case_id=case_id))
        if final_outcome and len(notes) < 20:
            flash("Provide an adjudication rationale of at least 20 characters for a final outcome.", "error")
            return redirect(url_for("case_detail", case_id=case_id))
        label_saved = False
        with tenant_session(session_factory, current_user.tenant_id) as session:
            case = session.scalar(
                select(Case).where(Case.id == case_id, Case.tenant_id == current_user.tenant_id)
            )
            if case is None:
                flash("Case not found.", "error")
                return redirect(url_for("dashboard"))
            old_status = case.status
            case.status = status
            case.analyst = current_user.username
            case.notes = notes or None
            case.updated_at = datetime.now(UTC)
            append_audit_event(
                session,
                case_id=case.id,
                actor=current_user.username,
                action="CASE_REVIEW_UPDATED",
                details=f"status: {old_status} -> {status}; notes_updated={bool(notes)}",
            )
            if final_outcome:
                event_id = session.scalar(
                    select(TransactionEvent.id).where(
                        TransactionEvent.case_id == case.id,
                        TransactionEvent.tenant_id == current_user.tenant_id,
                    )
                )
                if event_id is not None:
                    append_transaction_label(
                        session,
                        transaction_event_id=event_id,
                        case_id=case.id,
                        tenant_id=current_user.tenant_id,
                        actor_user_id=current_user.id,
                        label_code=status,
                        rationale=notes,
                    )
                    label_saved = True
            session.commit()
        if final_outcome and not label_saved:
            flash(
                "Review decision saved; this case has no realtime model event for performance evaluation.",
                "warning",
            )
        elif label_saved:
            flash("Review decision and adjudicated outcome saved.", "success")
        else:
            flash("Review decision saved.", "success")
        return redirect(url_for("case_detail", case_id=case_id))

    @app.post("/score")
    @login_required
    @require_roles(*BATCH_SCORE_ROLES)
    def score_upload():
        if cfg.environment == "production":
            return render_template(
                "error.html",
                code=403,
                message=(
                    "Unverified CSV batch scoring is disabled in production. "
                    "Production scoring must use the authenticated producer and trusted feature-provider path."
                ),
            ), 403
        upload = request.files.get("file")
        if upload is None or not upload.filename:
            flash("Choose a CSV file to score.", "error")
            return redirect(url_for("dashboard"))
        if Path(upload.filename).suffix.lower() != ".csv":
            flash("Only CSV uploads are supported.", "error")
            return redirect(url_for("dashboard"))
        try:
            header = pd.read_csv(upload, nrows=0)
            if len(header.columns) > cfg.max_upload_columns:
                raise ValueError("CSV contains more columns than the configured limit.")
            upload.stream.seek(0)
            frame = pd.read_csv(upload, low_memory=False, nrows=cfg.max_upload_rows + 1)
            if len(frame) > cfg.max_upload_rows:
                raise ValueError("CSV exceeds the configured row limit.")
            bundle = get_bundle_cached()
            scored = score_dataframe(frame, bundle)
            with tenant_session(session_factory, current_user.tenant_id) as session:
                count = create_cases(
                    session,
                    scored,
                    actor=current_user.username,
                    feature_columns=bundle["feature_columns"],
                    tenant_id=current_user.tenant_id,
                )
            flash(f"Scored {len(scored)} transactions; added {count} cases to the queue.", "success")
        except Exception:
            app.logger.exception("Batch scoring failed for authenticated user %s", current_user.username)
            flash("Scoring failed. Check the CSV contract and protected server logs.", "error")
        return redirect(url_for("dashboard"))

    @app.errorhandler(413)
    def request_too_large(_error):
        if request.path.startswith("/api/"):
            return jsonify({"error": "Request body exceeds the configured limit.", "code": "PAYLOAD_TOO_LARGE"}), 413
        flash("Upload exceeds the configured size limit.", "error")
        return redirect(url_for("dashboard"))

    @app.errorhandler(429)
    def rate_limited(_error):
        if request.path.startswith("/api/"):
            return jsonify({"error": "Request quota exceeded.", "code": "RATE_LIMITED"}), 429
        return render_template("error.html", code=429, message="Request quota exceeded. Try again later."), 429

    @app.errorhandler(500)
    def internal_error(_error):
        app.logger.exception("Unhandled application error")
        if request.path.startswith("/api/"):
            return jsonify({"error": "Internal server error.", "code": "INTERNAL_ERROR"}), 500
        return render_template("error.html", code=500, message="The request could not be completed."), 500

    # Apply the final retry hint at the WSGI boundary, after Flask-Limiter and
    # all Flask after_request hooks have completed. This is deliberately scoped
    # to transaction ingestion responses, not other rate-limited API endpoints.
    original_wsgi_app = app.wsgi_app

    def enforce_ingestion_retry_after(environ, start_response):
        if environ.get("PATH_INFO") != "/api/transactions" or environ.get("REQUEST_METHOD") != "POST":
            return original_wsgi_app(environ, start_response)

        def start_response_with_retry(status, headers, exc_info=None):
            if status.startswith("503 "):
                headers = [
                    (name, value)
                    for name, value in headers
                    if name.lower() != "retry-after"
                ]
                headers.append(("Retry-After", "5"))
            return start_response(status, headers, exc_info)

        return original_wsgi_app(environ, start_response_with_retry)

    app.wsgi_app = enforce_ingestion_retry_after
    return app
