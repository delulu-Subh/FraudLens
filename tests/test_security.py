"""Regression tests for production configuration and browser security."""

import re

import pytest

pytest.importorskip("flask")
pytest.importorskip("flask_login")
pytest.importorskip("flask_wtf")
pytest.importorskip("flask_limiter")

from fraudlens.config import Settings
from fraudlens.security import create_local_user
from fraudlens.storage import init_database
from fraudlens.web.app import create_app


def test_production_settings_reject_known_or_missing_secrets():
    with pytest.raises(RuntimeError, match="FRAUDLENS_SECRET_KEY"):
        Settings(environment="production").validate_production()


def test_production_settings_reject_short_api_credentials():
    with pytest.raises(RuntimeError, match="FRAUDLENS_API_TOKEN"):
        Settings(
            environment="production",
            secret_key="s" * 48,
            api_token="short",
            rate_limit_storage_uri="redis://localhost:6379/0",
        ).validate_production()


def test_login_and_logout_are_csrf_protected(tmp_path):
    settings = Settings(
        data_dir=tmp_path / "data",
        artifact_dir=tmp_path / "artifacts",
        report_dir=tmp_path / "reports",
        database_url=f"sqlite:///{tmp_path / 'users.sqlite'}",
        secret_key="test-secret",
        api_token="test-api-token-0123456789-abcdef",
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
    sessions = init_database(f"sqlite:///{tmp_path / 'users.sqlite'}")
    create_local_user(
        sessions,
        username="hashed-user",
        password="correct-horse-battery-staple-123",
        role="auditor",
    )
    from sqlalchemy import select
    from fraudlens.storage import User

    with sessions() as session:
        user = session.scalar(select(User).where(User.username == "hashed-user"))
        assert user is not None
        assert user.password_hash != "correct-horse-battery-staple-123"
        assert user.password_hash.startswith("scrypt:")


def test_production_rejects_plaintext_redis_rate_limit_storage(tmp_path):
    with pytest.raises(RuntimeError, match="TLS Redis"):
        Settings(
            environment="production",
            secret_key="s" * 48,
            api_token="t" * 48,
            rate_limit_storage_uri="redis://localhost:6379/0",
            model_public_key_file=tmp_path / "public.pem",
        ).validate_production()
