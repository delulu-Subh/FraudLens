from __future__ import annotations

import pytest

from fraudlens.config import Settings


def test_production_migration_connection_uses_a_distinct_login_for_same_database():
    settings = Settings(
        environment="production",
        oidc_issuer="https://identity.example/issuer",
        oidc_client_id="fraudlens-test",
        oidc_client_secret="not-a-real-secret",
        oidc_redirect_uri="https://fraudlens.example/auth/oidc/callback",
        database_url=(
            "postgresql+psycopg://fraudlens_runtime:runtime-secret@db.example:5432/fraudlens"
            "?sslmode=verify-full&sslrootcert=/etc/ssl/root.pem"
        ),
        migration_database_url=(
            "postgresql+psycopg://fraudlens_migrator:migration-secret@db.example:5432/fraudlens"
            "?sslmode=verify-full&sslrootcert=/etc/ssl/root.pem"
        ),
    )
    assert settings.validate_migration_target() == settings.migration_database_url


def test_migration_connection_rejects_the_runtime_login():
    settings = Settings(
        database_url="postgresql+psycopg://fraudlens:secret@db.example:5432/fraudlens",
        migration_database_url="postgresql+psycopg://fraudlens:other@db.example:5432/fraudlens",
    )
    with pytest.raises(RuntimeError, match="distinct PostgreSQL login role"):
        settings.validate_migration_target()


def test_migration_connection_rejects_a_different_database_target():
    settings = Settings(
        database_url="postgresql+psycopg://fraudlens_runtime:secret@db.example:5432/fraudlens",
        migration_database_url="postgresql+psycopg://fraudlens_migrator:secret@db.example:5432/other",
    )
    with pytest.raises(RuntimeError, match="same PostgreSQL host, port and database"):
        settings.validate_migration_target()


def test_production_migration_connection_requires_verified_tls_on_both_urls():
    settings = Settings(
        environment="production",
        database_url=(
            "postgresql+psycopg://fraudlens_runtime:secret@db.example:5432/fraudlens"
            "?sslmode=verify-full"
        ),
        migration_database_url="postgresql+psycopg://fraudlens_migrator:secret@db.example:5432/fraudlens",
    )
    with pytest.raises(RuntimeError, match="Both production PostgreSQL connections"):
        settings.validate_migration_target()


def test_migration_command_requires_a_migration_url():
    settings = Settings(database_url="postgresql+psycopg://fraudlens@db.example/fraudlens")
    with pytest.raises(RuntimeError, match="FRAUDLENS_MIGRATION_DATABASE_URL"):
        settings.validate_migration_target()


def test_production_requires_a_tls_redis_streams_broker():
    settings = Settings(
        environment="production",
        secret_key="s" * 48,
        oidc_issuer="https://identity.example/issuer",
        oidc_client_id="fraudlens-test",
        oidc_client_secret="not-a-real-secret",
        oidc_redirect_uri="https://fraudlens.example/auth/oidc/callback",
        database_url=(
            "postgresql+psycopg://runtime:secret@db.example:5432/fraudlens"
            "?sslmode=verify-full"
        ),
        feature_provider="issuer_adapter:create_provider",
        rate_limit_storage_uri="rediss://rate-limit:6379/0?ssl_cert_reqs=required",
        broker_url="redis://broker:6379/1",
    )
    with pytest.raises(RuntimeError, match="FRAUDLENS_BROKER_URL"):
        settings.validate_production()


def test_production_runtime_rejects_a_migration_credential():
    settings = Settings(
        environment="production",
        migration_database_url=(
            "postgresql+psycopg://fraudlens_migrator:secret@db.example:5432/fraudlens"
        ),
    )
    with pytest.raises(RuntimeError, match="must not be present in a long-running production"):
        settings.validate_production()


def test_production_requires_a_positive_outbox_backpressure_limit():
    settings = Settings(environment="production", max_pending_outbox_events=0)
    with pytest.raises(RuntimeError, match="FRAUDLENS_MAX_PENDING_OUTBOX_EVENTS must be positive"):
        settings.validate_production()



def test_production_rejects_development_producer_token():
    settings = Settings(
        environment="production",
        secret_key="s" * 48,
        producer_token="legacy-development-token",
    )
    with pytest.raises(RuntimeError, match="FRAUDLENS_PRODUCER_TOKEN is development-only"):
        settings.validate_production()
