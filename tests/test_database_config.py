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



def test_production_accepts_authenticated_tls_sentinel_broker_with_one_peer_tolerated(tmp_path):
    public_key_file = tmp_path / "model_signing_public.pem"
    public_key_file.write_text("test-public-key-placeholder", encoding="utf-8")
    sentinel_urls = tuple(
        f"rediss://sentinel-user:sentinel-pass@sentinel-{index}.example:26379/0"
        "?ssl_cert_reqs=required&ssl_ca_certs=/run/secrets/redis-ca.pem"
        for index in range(1, 4)
    )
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
        broker_sentinel_urls=sentinel_urls,
        broker_sentinel_master_name="fraudlens-master",
        broker_sentinel_data_url=(
            "rediss://redis-app:redis-pass@unused-seed:6379/0"
            "?ssl_cert_reqs=required&ssl_ca_certs=/run/secrets/redis-ca.pem"
        ),
        broker_sentinel_min_other_sentinels=1,
        model_public_key_file=public_key_file,
    )
    settings.validate_production()
    assert settings.broker_configured is True


def test_production_rejects_sentinel_mode_without_three_members():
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
        broker_sentinel_urls=(
            "rediss://sentinel:sentinel-pass@sentinel-1:26379/0?ssl_cert_reqs=required",
            "rediss://sentinel:sentinel-pass@sentinel-2:26379/0?ssl_cert_reqs=required",
        ),
        broker_sentinel_master_name="fraudlens-master",
        broker_sentinel_data_url=(
            "rediss://redis:redis-pass@seed:6379/0?ssl_cert_reqs=required"
        ),
    )
    with pytest.raises(RuntimeError, match="at least three unique"):
        settings.validate_production()


def test_production_rejects_sentinel_without_verified_tls_or_acl_password():
    sentinel_urls = tuple(
        f"rediss://sentinel-user:sentinel-pass@sentinel-{index}.example:26379/0"
        "?ssl_cert_reqs=required"
        for index in range(1, 4)
    )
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
        broker_sentinel_urls=tuple(url.replace("rediss://", "redis://") for url in sentinel_urls),
        broker_sentinel_master_name="fraudlens-master",
        broker_sentinel_data_url=(
            "rediss://redis:redis-pass@seed:6379/0?ssl_cert_reqs=required"
        ),
    )
    with pytest.raises(RuntimeError, match="FRAUDLENS_BROKER_SENTINEL_URLS"):
        settings.validate_production()
