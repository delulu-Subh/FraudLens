"""Project configuration and filesystem conventions."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from dotenv import load_dotenv
from sqlalchemy.engine import make_url

PROJECT_ROOT = Path(__file__).resolve().parents[2]


@dataclass(frozen=True)
class Settings:
    data_dir: Path = PROJECT_ROOT / "data"
    artifact_dir: Path = PROJECT_ROOT / "artifacts"
    report_dir: Path = PROJECT_ROOT / "reports"
    model_bundle: Path = PROJECT_ROOT / "artifacts" / "model_bundle.joblib"
    database_url: str = f"sqlite:///{(PROJECT_ROOT / 'instance' / 'fraudlens.db').as_posix()}"
    migration_database_url: str | None = None
    broker_url: str | None = None
    broker_sentinel_urls: tuple[str, ...] = ()
    broker_sentinel_master_name: str | None = None
    broker_sentinel_data_url: str | None = None
    broker_sentinel_min_other_sentinels: int = 1
    event_handler: str | None = None
    secret_key: str | None = None
    producer_token: str | None = None
    feature_provider: str | None = None
    issuer_api_base_url: str | None = None
    issuer_api_token: str | None = None
    issuer_source_system: str | None = None
    issuer_response_public_key_file: Path | None = None
    issuer_response_key_id: str | None = None
    issuer_feature_map_json: str | None = None
    issuer_client_certificate_file: Path | None = None
    issuer_client_key_file: Path | None = None
    issuer_ca_file: Path | None = None
    issuer_timeout_seconds: float = 5.0
    oidc_issuer: str | None = None
    oidc_client_id: str | None = None
    oidc_client_secret: str | None = None
    oidc_redirect_uri: str | None = None
    environment: str = "development"
    rate_limit_storage_uri: str = "memory://"
    model_public_key_file: Path | None = None
    max_upload_mb: int = 25
    max_upload_rows: int = 100_000
    max_upload_columns: int = 256
    max_pending_outbox_events: int = 10_000
    monitoring_webhook_url: str | None = None
    monitoring_webhook_secret: str | None = None
    monitoring_webhook_timeout_seconds: float = 5.0

    @classmethod
    def from_env(cls) -> Settings:
        load_dotenv(PROJECT_ROOT / ".env", override=False)
        public_key = os.getenv("FRAUDLENS_MODEL_PUBLIC_KEY_FILE")
        return cls(
            model_bundle=Path(
                os.getenv(
                    "FRAUDLENS_MODEL_BUNDLE",
                    str(PROJECT_ROOT / "artifacts" / "model_bundle.joblib"),
                )
            ),
            database_url=os.getenv(
                "FRAUDLENS_DATABASE_URL",
                f"sqlite:///{(PROJECT_ROOT / 'instance' / 'fraudlens.db').as_posix()}",
            ),
            migration_database_url=os.getenv("FRAUDLENS_MIGRATION_DATABASE_URL"),
            broker_url=os.getenv("FRAUDLENS_BROKER_URL"),
            broker_sentinel_urls=tuple(
                item.strip()
                for item in os.getenv("FRAUDLENS_BROKER_SENTINEL_URLS", "").split(",")
                if item.strip()
            ),
            broker_sentinel_master_name=os.getenv("FRAUDLENS_BROKER_SENTINEL_MASTER_NAME"),
            broker_sentinel_data_url=os.getenv("FRAUDLENS_BROKER_SENTINEL_DATA_URL"),
            broker_sentinel_min_other_sentinels=int(
                os.getenv("FRAUDLENS_BROKER_SENTINEL_MIN_OTHER_SENTINELS", "1")
            ),
            event_handler=os.getenv("FRAUDLENS_EVENT_HANDLER"),
            secret_key=os.getenv("FRAUDLENS_SECRET_KEY"),
            producer_token=os.getenv("FRAUDLENS_PRODUCER_TOKEN"),
            feature_provider=os.getenv("FRAUDLENS_FEATURE_PROVIDER"),
            issuer_api_base_url=os.getenv("FRAUDLENS_ISSUER_API_BASE_URL"),
            issuer_api_token=os.getenv("FRAUDLENS_ISSUER_API_TOKEN"),
            issuer_source_system=os.getenv("FRAUDLENS_ISSUER_SOURCE_SYSTEM"),
            issuer_response_public_key_file=(
                Path(os.environ["FRAUDLENS_ISSUER_RESPONSE_PUBLIC_KEY_FILE"])
                if os.getenv("FRAUDLENS_ISSUER_RESPONSE_PUBLIC_KEY_FILE") else None
            ),
            issuer_response_key_id=os.getenv("FRAUDLENS_ISSUER_RESPONSE_KEY_ID"),
            issuer_feature_map_json=os.getenv("FRAUDLENS_ISSUER_FEATURE_MAP_JSON"),
            issuer_client_certificate_file=(
                Path(os.environ["FRAUDLENS_ISSUER_CLIENT_CERT_FILE"])
                if os.getenv("FRAUDLENS_ISSUER_CLIENT_CERT_FILE") else None
            ),
            issuer_client_key_file=(
                Path(os.environ["FRAUDLENS_ISSUER_CLIENT_KEY_FILE"])
                if os.getenv("FRAUDLENS_ISSUER_CLIENT_KEY_FILE") else None
            ),
            issuer_ca_file=(
                Path(os.environ["FRAUDLENS_ISSUER_CA_FILE"])
                if os.getenv("FRAUDLENS_ISSUER_CA_FILE") else None
            ),
            issuer_timeout_seconds=float(os.getenv("FRAUDLENS_ISSUER_API_TIMEOUT_SECONDS", "5")),
            oidc_issuer=os.getenv("FRAUDLENS_OIDC_ISSUER"),
            oidc_client_id=os.getenv("FRAUDLENS_OIDC_CLIENT_ID"),
            oidc_client_secret=os.getenv("FRAUDLENS_OIDC_CLIENT_SECRET"),
            oidc_redirect_uri=os.getenv("FRAUDLENS_OIDC_REDIRECT_URI"),
            environment=os.getenv("FRAUDLENS_ENV", "development").strip().lower(),
            rate_limit_storage_uri=os.getenv("FRAUDLENS_RATE_LIMIT_STORAGE_URI", "memory://"),
            model_public_key_file=Path(public_key) if public_key else None,
            max_upload_mb=int(os.getenv("FRAUDLENS_MAX_UPLOAD_MB", "25")),
            max_upload_rows=int(os.getenv("FRAUDLENS_MAX_UPLOAD_ROWS", "100000")),
            max_upload_columns=int(os.getenv("FRAUDLENS_MAX_UPLOAD_COLUMNS", "256")),
            max_pending_outbox_events=int(os.getenv("FRAUDLENS_MAX_PENDING_OUTBOX_EVENTS", "10000")),
            monitoring_webhook_url=os.getenv("FRAUDLENS_MONITORING_WEBHOOK_URL"),
            monitoring_webhook_secret=os.getenv("FRAUDLENS_MONITORING_WEBHOOK_SECRET"),
            monitoring_webhook_timeout_seconds=float(
                os.getenv("FRAUDLENS_MONITORING_WEBHOOK_TIMEOUT_SECONDS", "5")
            ),
        )

    @property
    def broker_configured(self) -> bool:
        """Whether exactly one complete direct or Sentinel broker configuration exists."""
        sentinel_values = bool(
            self.broker_sentinel_urls
            or self.broker_sentinel_master_name
            or self.broker_sentinel_data_url
        )
        if sentinel_values:
            return bool(
                not self.broker_url
                and len(self.broker_sentinel_urls) >= 3
                and self.broker_sentinel_master_name
                and self.broker_sentinel_data_url
            )
        return bool(self.broker_url)

    @staticmethod
    def _validate_tls_redis_url(
        value: str | None,
        setting_name: str,
        *,
        require_password: bool = False,
        require_explicit_port: bool = False,
    ) -> None:
        parsed = urlsplit(value or "")
        options = parse_qs(parsed.query, keep_blank_values=True)
        if (
            parsed.scheme != "rediss"
            or not parsed.hostname
            or (parsed.username is not None and not parsed.password)
            or (require_explicit_port and parsed.port is None)
            or options.get("ssl_cert_reqs", [""])[-1].lower() != "required"
            or options.get("ssl_check_hostname", ["true"])[-1].lower()
            not in {"true", "1", "yes"}
            or (require_password and not parsed.password)
            or parsed.fragment
        ):
            authentication = " with an ACL password" if require_password else ""
            raise RuntimeError(
                f"{setting_name} must be an authenticated{authentication} rediss:// URL "
                "with ssl_cert_reqs=required and hostname verification enabled."
            )

    def validate_monitoring_notifications(self) -> bool:
        """Validate the optional external monitoring notification destination."""
        from fraudlens.monitoring_notifications import validate_monitoring_webhook

        enabled = validate_monitoring_webhook(
            self.monitoring_webhook_url,
            self.monitoring_webhook_secret,
        )
        if not 0.5 <= self.monitoring_webhook_timeout_seconds <= 15:
            raise RuntimeError(
                "FRAUDLENS_MONITORING_WEBHOOK_TIMEOUT_SECONDS must be between 0.5 and 15."
            )
        return enabled

    def validate_production(self) -> None:
        if self.environment != "production":
            return
        if self.migration_database_url:
            raise RuntimeError(
                "FRAUDLENS_MIGRATION_DATABASE_URL must not be present in a long-running production service or worker."
            )
        if self.max_pending_outbox_events < 1:
            raise RuntimeError("FRAUDLENS_MAX_PENDING_OUTBOX_EVENTS must be positive.")
        if not self.secret_key or len(self.secret_key) < 32:
            raise RuntimeError("FRAUDLENS_SECRET_KEY must contain at least 32 characters in production.")
        if self.producer_token:
            raise RuntimeError(
                "FRAUDLENS_PRODUCER_TOKEN is development-only; production must use "
                "OAuth2 client credentials and scoped access tokens."
            )
        if not all((self.oidc_issuer, self.oidc_client_id, self.oidc_client_secret, self.oidc_redirect_uri)):
            raise RuntimeError(
                "Production investigator authentication requires FRAUDLENS_OIDC_ISSUER, "
                "FRAUDLENS_OIDC_CLIENT_ID, FRAUDLENS_OIDC_CLIENT_SECRET and "
                "FRAUDLENS_OIDC_REDIRECT_URI."
            )
        issuer_url = urlsplit(self.oidc_issuer or "")
        redirect_url = urlsplit(self.oidc_redirect_uri or "")
        if (
            issuer_url.scheme != "https"
            or not issuer_url.hostname
            or issuer_url.username
            or issuer_url.password
            or issuer_url.query
            or issuer_url.fragment
            or len(self.oidc_issuer or "") > 255
        ):
            raise RuntimeError(
                "FRAUDLENS_OIDC_ISSUER must be an HTTPS issuer URL without credentials, query or fragment."
            )
        if (
            redirect_url.scheme != "https"
            or not redirect_url.hostname
            or redirect_url.username
            or redirect_url.password
            or redirect_url.query
            or redirect_url.fragment
        ):
            raise RuntimeError(
                "FRAUDLENS_OIDC_REDIRECT_URI must be an absolute HTTPS callback URL without credentials, query or fragment."
            )
        if len(self.oidc_client_secret or "") < 16:
            raise RuntimeError("FRAUDLENS_OIDC_CLIENT_SECRET must contain at least 16 characters.")
        if not self.database_url.startswith(("postgresql://", "postgresql+")):
            raise RuntimeError("Production requires PostgreSQL; SQLite is restricted to local development and tests.")
        if "sslmode=verify-full" not in self.database_url:
            raise RuntimeError("Production PostgreSQL connections must use sslmode=verify-full.")
        if not self.feature_provider or ":" not in self.feature_provider:
            raise RuntimeError("FRAUDLENS_FEATURE_PROVIDER must be module:factory in production.")
        if self.feature_provider == "fraudlens.feature_provider:create_issuer_feature_provider":
            required_issuer_values = (
                self.issuer_api_base_url,
                self.issuer_api_token,
                self.issuer_source_system,
                self.issuer_response_public_key_file,
                self.issuer_response_key_id,
                self.issuer_feature_map_json,
                self.issuer_client_certificate_file,
                self.issuer_client_key_file,
                self.issuer_ca_file,
            )
            if not all(required_issuer_values):
                raise RuntimeError(
                    "The signed issuer adapter requires FRAUDLENS_ISSUER_API_BASE_URL, "
                    "FRAUDLENS_ISSUER_API_TOKEN, FRAUDLENS_ISSUER_SOURCE_SYSTEM, "
                    "FRAUDLENS_ISSUER_RESPONSE_PUBLIC_KEY_FILE, "
                    "FRAUDLENS_ISSUER_RESPONSE_KEY_ID, "
                    "FRAUDLENS_ISSUER_FEATURE_MAP_JSON, FRAUDLENS_ISSUER_CLIENT_CERT_FILE, "
                    "FRAUDLENS_ISSUER_CLIENT_KEY_FILE and FRAUDLENS_ISSUER_CA_FILE."
                )
            issuer_url = urlsplit(self.issuer_api_base_url or "")
            if (
                issuer_url.scheme != "https"
                or not issuer_url.hostname
                or issuer_url.username
                or issuer_url.password
                or issuer_url.query
                or issuer_url.fragment
            ):
                raise RuntimeError("FRAUDLENS_ISSUER_API_BASE_URL must be HTTPS without embedded credentials.")
            if len(self.issuer_api_token or "") < 32:
                raise RuntimeError("FRAUDLENS_ISSUER_API_TOKEN must contain at least 32 characters.")
            if not 0.5 <= self.issuer_timeout_seconds <= 15:
                raise RuntimeError("FRAUDLENS_ISSUER_API_TIMEOUT_SECONDS must be between 0.5 and 15.")
            if not self.issuer_source_system or len(self.issuer_source_system) > 80:
                raise RuntimeError("FRAUDLENS_ISSUER_SOURCE_SYSTEM must contain 1-80 characters.")
            if not self.issuer_response_key_id or len(self.issuer_response_key_id) > 80:
                raise RuntimeError("FRAUDLENS_ISSUER_RESPONSE_KEY_ID must contain 1-80 characters.")
            try:
                import json
                feature_map = json.loads(self.issuer_feature_map_json or "")
            except json.JSONDecodeError:
                raise RuntimeError("FRAUDLENS_ISSUER_FEATURE_MAP_JSON must be valid JSON.") from None
            if not isinstance(feature_map, dict) or not feature_map:
                raise RuntimeError("FRAUDLENS_ISSUER_FEATURE_MAP_JSON must be a non-empty JSON object.")
            for path in (
                self.issuer_response_public_key_file,
                self.issuer_client_certificate_file,
                self.issuer_client_key_file,
                self.issuer_ca_file,
            ):
                if not path or not path.is_file():
                    raise RuntimeError("An issuer public key, mTLS certificate, key or CA file is missing.")

        if (
            not self.rate_limit_storage_uri.startswith("rediss://")
            or "ssl_cert_reqs=required" not in self.rate_limit_storage_uri
        ):
            raise RuntimeError(
                "Production rate limiting requires TLS Redis storage with ssl_cert_reqs=required."
            )
        sentinel_mode = bool(
            self.broker_sentinel_urls
            or self.broker_sentinel_master_name
            or self.broker_sentinel_data_url
        )
        if sentinel_mode:
            if self.broker_url:
                raise RuntimeError(
                    "Use FRAUDLENS_BROKER_URL for direct Redis or Sentinel settings, not both."
                )
            if (
                len(self.broker_sentinel_urls) < 3
                or len(set(self.broker_sentinel_urls)) != len(self.broker_sentinel_urls)
                or not self.broker_sentinel_master_name
                or len(self.broker_sentinel_master_name) > 80
                or not all(
                    char.isalnum() or char in "._-"
                    for char in self.broker_sentinel_master_name
                )
            ):
                raise RuntimeError(
                    "Sentinel mode requires at least three unique FRAUDLENS_BROKER_SENTINEL_URLS "
                    "and a valid FRAUDLENS_BROKER_SENTINEL_MASTER_NAME."
                )
            if (
                isinstance(self.broker_sentinel_min_other_sentinels, bool)
                or not isinstance(self.broker_sentinel_min_other_sentinels, int)
                or not 1
                <= self.broker_sentinel_min_other_sentinels
                <= len(self.broker_sentinel_urls) - 2
            ):
                raise RuntimeError(
                    "FRAUDLENS_BROKER_SENTINEL_MIN_OTHER_SENTINELS must allow one Sentinel "
                    "to be unavailable while retaining a peer."
                )
            addresses = set()
            for sentinel_url in self.broker_sentinel_urls:
                self._validate_tls_redis_url(
                    sentinel_url,
                    "FRAUDLENS_BROKER_SENTINEL_URLS",
                    require_password=True,
                    require_explicit_port=True,
                )
                parsed = urlsplit(sentinel_url)
                address = (parsed.hostname, parsed.port)
                if address in addresses:
                    raise RuntimeError("FRAUDLENS_BROKER_SENTINEL_URLS must use unique host/port pairs.")
                addresses.add(address)
                sentinel_db = parse_qs(parsed.query).get(
                    "db", [parsed.path.strip("/") or "0"]
                )[-1]
                if sentinel_db != "0":
                    raise RuntimeError("Redis Sentinel control-plane URLs must use database 0.")
            self._validate_tls_redis_url(
                self.broker_sentinel_data_url,
                "FRAUDLENS_BROKER_SENTINEL_DATA_URL",
                require_password=True,
            )
        else:
            self._validate_tls_redis_url(
                self.broker_url,
                "FRAUDLENS_BROKER_URL",
            )
        if not self.model_public_key_file or not self.model_public_key_file.is_file():
            raise RuntimeError("FRAUDLENS_MODEL_PUBLIC_KEY_FILE must point to an Ed25519 public key.")
        if self.max_upload_rows < 1 or self.max_upload_columns < 1:
            raise RuntimeError("Upload row and column limits must be positive integers.")


    def validate_migration_target(self) -> str:
        """Validate the separate migration connection; call only in the migration process."""
        if not self.migration_database_url:
            raise RuntimeError(
                "FRAUDLENS_MIGRATION_DATABASE_URL is required for database migrations."
            )
        runtime_url = make_url(self.database_url)
        migration_url = make_url(self.migration_database_url)
        if (
            runtime_url.get_backend_name() != "postgresql"
            or migration_url.get_backend_name() != "postgresql"
            or not runtime_url.username
            or not migration_url.username
            or runtime_url.username == migration_url.username
        ):
            raise RuntimeError(
                "The migration URL must use a distinct PostgreSQL login role from the runtime URL."
            )
        if (
            runtime_url.host != migration_url.host
            or runtime_url.port != migration_url.port
            or runtime_url.database != migration_url.database
        ):
            raise RuntimeError(
                "Migration and runtime URLs must target the same PostgreSQL host, port and database."
            )
        if self.environment == "production" and (
            runtime_url.query.get("sslmode") != "verify-full"
            or migration_url.query.get("sslmode") != "verify-full"
        ):
            raise RuntimeError(
                "Both production PostgreSQL connections must use sslmode=verify-full."
            )
        return self.migration_database_url


def ensure_project_dirs(settings: Settings | None = None) -> None:
    cfg = settings or Settings.from_env()
    for path in (cfg.data_dir / "raw", cfg.data_dir / "processed", cfg.artifact_dir, cfg.report_dir):
        path.mkdir(parents=True, exist_ok=True)
    (PROJECT_ROOT / "instance").mkdir(parents=True, exist_ok=True)
