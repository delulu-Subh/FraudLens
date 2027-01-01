"""Regression tests for production configuration and browser security."""

import re

import pytest
from sqlalchemy import select

from fraudlens.config import Settings
from fraudlens.storage import User, init_database


def test_production_settings_reject_known_or_missing_secrets():
    with pytest.raises(RuntimeError, match="FRAUDLENS_SECRET_KEY"):
        Settings(environment="production").validate_production()


def test_production_requires_a_server_side_feature_provider():
    with pytest.raises(RuntimeError, match="FRAUDLENS_FEATURE_PROVIDER"):
        Settings(
            environment="production",
            secret_key="s" * 48,
            oidc_issuer="https://identity.example/issuer",
            oidc_client_id="fraudlens-test",
            oidc_client_secret="not-a-real-secret",
            oidc_redirect_uri="https://fraudlens.example/auth/oidc/callback",
            database_url="postgresql+psycopg://user:password@localhost/fraudlens?sslmode=verify-full",
            rate_limit_storage_uri="rediss://redis.example:6379/0?ssl_cert_reqs=required",
            broker_url="rediss://broker.example:6379/1?ssl_cert_reqs=required",
        ).validate_production()


def test_login_and_logout_are_csrf_protected(tmp_path):
    pytest.importorskip("flask")
    pytest.importorskip("flask_login")
    pytest.importorskip("flask_wtf")
    pytest.importorskip("flask_limiter")
    from fraudlens.security import create_local_user
    from fraudlens.web.app import create_app

    settings = Settings(
        data_dir=tmp_path / "data",
        artifact_dir=tmp_path / "artifacts",
        report_dir=tmp_path / "reports",
        database_url=f"sqlite:///{tmp_path / 'users.sqlite'}",
        secret_key="test-secret",
        environment="testing",
    )
    app = create_app(settings)
    create_local_user(
        app.extensions["fraudlens_session_factory"],
        username="security-test",
        password="correct-horse-battery-staple-123",
        role="fraud_analyst",
    )
    client = app.test_client()

    rejected = client.post(
        "/login",
        data={"username": "security-test", "password": "correct-horse-battery-staple-123"},
    )
    assert rejected.status_code == 400

    page = client.get("/login")
    token = re.search(r'name="csrf_token" value="([^"]+)"', page.get_data(as_text=True))
    assert token
    signed_in = client.post(
        "/login",
        data={
            "username": "security-test",
            "password": "correct-horse-battery-staple-123",
            "csrf_token": token.group(1),
        },
    )
    assert signed_in.status_code == 302

    # A forged cross-site POST without a CSRF token must not end or mutate the session.
    logout = client.post("/logout")
    assert logout.status_code == 400
    assert client.get("/").status_code == 200


def test_passwords_are_not_stored_in_plaintext(tmp_path):
    pytest.importorskip("flask_login")
    from fraudlens.security import create_local_user

    sessions = init_database(f"sqlite:///{tmp_path / 'users.sqlite'}")
    create_local_user(
        sessions,
        username="hashed-user",
        password="correct-horse-battery-staple-123",
        role="auditor",
    )
    with sessions() as session:
        user = session.scalar(select(User).where(User.username == "hashed-user"))
        assert user is not None
        assert user.password_hash != "correct-horse-battery-staple-123"
        assert user.password_hash.startswith("scrypt:")


def test_production_rejects_sqlite_database(tmp_path):
    with pytest.raises(RuntimeError, match="PostgreSQL"):
        Settings(
            environment="production",
            secret_key="s" * 48,
            oidc_issuer="https://identity.example/issuer",
            oidc_client_id="fraudlens-test",
            oidc_client_secret="not-a-real-secret",
            oidc_redirect_uri="https://fraudlens.example/auth/oidc/callback",
            database_url="sqlite:///not-production.sqlite",
            feature_provider="trusted_features:build_provider",
            rate_limit_storage_uri="rediss://redis.example:6379/0?ssl_cert_reqs=required",
            broker_url="rediss://broker.example:6379/1?ssl_cert_reqs=required",
            model_public_key_file=tmp_path / "public.pem",
        ).validate_production()


def test_production_rejects_plaintext_redis_rate_limit_storage(tmp_path):
    with pytest.raises(RuntimeError, match="TLS Redis"):
        Settings(
            environment="production",
            secret_key="s" * 48,
            oidc_issuer="https://identity.example/issuer",
            oidc_client_id="fraudlens-test",
            oidc_client_secret="not-a-real-secret",
            oidc_redirect_uri="https://fraudlens.example/auth/oidc/callback",
            database_url="postgresql+psycopg://user:password@localhost/fraudlens?sslmode=verify-full",
            feature_provider="trusted_features:build_provider",
            rate_limit_storage_uri="redis://localhost:6379/0",
            broker_url="rediss://broker.example:6379/1?ssl_cert_reqs=required",
            model_public_key_file=tmp_path / "public.pem",
        ).validate_production()


def test_production_rejects_unverified_postgresql_tls(tmp_path):
    with pytest.raises(RuntimeError, match="sslmode=verify-full"):
        Settings(
            environment="production",
            secret_key="s" * 48,
            oidc_issuer="https://identity.example/issuer",
            oidc_client_id="fraudlens-test",
            oidc_client_secret="not-a-real-secret",
            oidc_redirect_uri="https://fraudlens.example/auth/oidc/callback",
            database_url="postgresql+psycopg://user:password@localhost/fraudlens",
            feature_provider="trusted_features:build_provider",
            rate_limit_storage_uri="rediss://redis.example:6379/0?ssl_cert_reqs=required",
            broker_url="rediss://broker.example:6379/1?ssl_cert_reqs=required",
            model_public_key_file=tmp_path / "public.pem",
        ).validate_production()
