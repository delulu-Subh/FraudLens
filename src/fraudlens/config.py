"""Project configuration and filesystem conventions."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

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
    secret_key: str | None = None
    producer_token: str | None = None
    feature_provider: str | None = None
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
            secret_key=os.getenv("FRAUDLENS_SECRET_KEY"),
            producer_token=os.getenv("FRAUDLENS_PRODUCER_TOKEN"),
            feature_provider=os.getenv("FRAUDLENS_FEATURE_PROVIDER"),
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
        )

    def validate_production(self) -> None:
        if self.environment != "production":
            return
        if not self.secret_key or len(self.secret_key) < 32:
            raise RuntimeError("FRAUDLENS_SECRET_KEY must contain at least 32 characters in production.")
        if not all((self.oidc_issuer, self.oidc_client_id, self.oidc_client_secret, self.oidc_redirect_uri)):
            raise RuntimeError(
                "Production investigator authentication requires FRAUDLENS_OIDC_ISSUER, "
                "FRAUDLENS_OIDC_CLIENT_ID, FRAUDLENS_OIDC_CLIENT_SECRET and "
                "FRAUDLENS_OIDC_REDIRECT_URI."
            )
        issuer_url = urlsplit(self.oidc_issuer or "")
        redirect_url = urlsplit(self.oidc_redirect_uri or "")
        if issuer_url.scheme != "https" or not issuer_url.netloc:
            raise RuntimeError("FRAUDLENS_OIDC_ISSUER must be an HTTPS issuer URL.")
        if redirect_url.scheme != "https" or not redirect_url.netloc:
            raise RuntimeError("FRAUDLENS_OIDC_REDIRECT_URI must be an absolute HTTPS URL.")
        if not self.database_url.startswith(("postgresql://", "postgresql+")):
            raise RuntimeError("Production requires PostgreSQL; SQLite is restricted to local development and tests.")
        if "sslmode=verify-full" not in self.database_url:
            raise RuntimeError("Production PostgreSQL connections must use sslmode=verify-full.")
        if not self.feature_provider or ":" not in self.feature_provider:
            raise RuntimeError("FRAUDLENS_FEATURE_PROVIDER must be module:factory in production.")
        if (
            not self.rate_limit_storage_uri.startswith("rediss://")
            or "ssl_cert_reqs=required" not in self.rate_limit_storage_uri
        ):
            raise RuntimeError(
                "Production rate limiting requires TLS Redis storage with ssl_cert_reqs=required."
            )
        if (
            not self.broker_url
            or not self.broker_url.startswith("rediss://")
            or "ssl_cert_reqs=required" not in self.broker_url
        ):
            raise RuntimeError(
                "Production event delivery requires FRAUDLENS_BROKER_URL using TLS Redis Streams."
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
