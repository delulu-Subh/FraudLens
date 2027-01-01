from __future__ import annotations

import base64
import hashlib
from datetime import UTC, datetime, timedelta

from sqlalchemy import select

from fraudlens.config import Settings
from fraudlens.storage import (
    ProducerAccessToken,
    authenticate_producer_access_token,
    create_producer_credential,
    init_database,
    issue_producer_access_token,
    revoke_producer_credential,
)
from fraudlens.web.app import create_app


def _basic_header(client_id: str, client_secret: str) -> str:
    value = base64.b64encode(f"{client_id}:{client_secret}".encode("utf-8")).decode("ascii")
    return f"Basic {value}"


def test_oauth_client_credentials_issues_hashed_short_lived_scoped_token(tmp_path):
    settings = Settings(
        data_dir=tmp_path / "data",
        artifact_dir=tmp_path / "artifacts",
        report_dir=tmp_path / "reports",
        database_url=f"sqlite:///{tmp_path / 'oauth.sqlite'}",
        secret_key="oauth-test-secret",
        environment="testing",
    )
    app = create_app(settings)
    sessions = app.extensions["fraudlens_session_factory"]
    client_id, client_secret = create_producer_credential(
        sessions,
        tenant_slug="default",
        name="OAuth test producer",
    )
    client = app.test_client()

    response = client.post(
        "/oauth/token",
        data={"grant_type": "client_credentials", "scope": "transactions:write"},
        headers={"Authorization": _basic_header(client_id, client_secret)},
    )
    assert response.status_code == 200
    assert response.headers["Cache-Control"] == "no-store"
    token_response = response.get_json()
    assert token_response["token_type"] == "Bearer"
    assert token_response["expires_in"] == 900
    assert token_response["scope"] == "transactions:write"
    access_token = token_response["access_token"]
    assert access_token.startswith("flx_at_")

    with sessions() as session:
        row = session.scalar(select(ProducerAccessToken))
        assert row is not None
        assert row.token_hash == hashlib.sha256(access_token.encode()).hexdigest()
        assert row.token_hash != access_token
        assert row.scopes == ["transactions:write"]
        assert row.expires_at is not None
    identity = authenticate_producer_access_token(sessions, access_token)
    assert identity is not None
    assert identity["public_id"] == client_id
    assert identity["tenant_id"] == 1
    assert identity["scopes"] == ["transactions:write"]
    assert authenticate_producer_access_token(
        sessions, access_token, required_scope="cases:read"
    ) is None


def test_oauth_token_endpoint_rejects_bad_client_grant_and_scope(tmp_path):
    settings = Settings(
        database_url=f"sqlite:///{tmp_path / 'oauth-errors.sqlite'}",
        secret_key="oauth-test-secret",
        environment="testing",
    )
    app = create_app(settings)
    sessions = app.extensions["fraudlens_session_factory"]
    client_id, client_secret = create_producer_credential(
        sessions,
        tenant_slug="default",
        name="OAuth errors producer",
    )
    client = app.test_client()

    no_basic = client.post("/oauth/token", data={"grant_type": "client_credentials"})
    assert no_basic.status_code == 401
    assert no_basic.headers["WWW-Authenticate"].startswith("Basic")

    wrong_grant = client.post(
        "/oauth/token",
        data={"grant_type": "password"},
        headers={"Authorization": _basic_header(client_id, client_secret)},
    )
    assert wrong_grant.status_code == 400
    assert wrong_grant.get_json()["error"] == "unsupported_grant_type"

    bad_scope = client.post(
        "/oauth/token",
        data={"grant_type": "client_credentials", "scope": "transactions:write admin:*"},
        headers={"Authorization": _basic_header(client_id, client_secret)},
    )
    assert bad_scope.status_code == 400
    assert bad_scope.get_json()["error"] == "invalid_scope"

    bad_client = client.post(
        "/oauth/token",
        data={"grant_type": "client_credentials"},
        headers={"Authorization": _basic_header(client_id, "wrong-client-secret")},
    )
    assert bad_client.status_code == 401
    assert bad_client.get_json()["error"] == "invalid_client"


def test_access_token_expiry_and_parent_revocation_are_enforced(tmp_path):
    settings = Settings(
        database_url=f"sqlite:///{tmp_path / 'oauth-revoke.sqlite'}",
        secret_key="oauth-test-secret",
        environment="testing",
    )
    app = create_app(settings)
    sessions = app.extensions["fraudlens_session_factory"]
    client_id, client_secret = create_producer_credential(
        sessions,
        tenant_slug="default",
        name="OAuth revocation producer",
    )
    client = app.test_client()
    response = client.post(
        "/oauth/token",
        data={"grant_type": "client_credentials"},
        headers={"Authorization": _basic_header(client_id, client_secret)},
    )
    access_token = response.get_json()["access_token"]
    assert authenticate_producer_access_token(sessions, access_token) is not None

    with sessions() as session:
        row = session.scalar(select(ProducerAccessToken))
        row.expires_at = datetime.now(UTC) - timedelta(seconds=1)
        session.commit()
    assert authenticate_producer_access_token(sessions, access_token) is None

    response = client.post(
        "/oauth/token",
        data={"grant_type": "client_credentials"},
        headers={"Authorization": _basic_header(client_id, client_secret)},
    )
    refreshed = response.get_json()["access_token"]
    assert authenticate_producer_access_token(sessions, refreshed) is not None
    revoke_response = client.post(
        "/oauth/revoke",
        data={"token": refreshed},
        headers={"Authorization": _basic_header(client_id, client_secret)},
    )
    assert revoke_response.status_code == 200
    assert authenticate_producer_access_token(sessions, refreshed) is None

    response = client.post(
        "/oauth/token",
        data={"grant_type": "client_credentials"},
        headers={"Authorization": _basic_header(client_id, client_secret)},
    )
    assert authenticate_producer_access_token(
        sessions, response.get_json()["access_token"]
    ) is not None
    revoke_producer_credential(sessions, client_id)
    assert authenticate_producer_access_token(sessions, refreshed) is None


def test_production_ingestion_guard_rejects_legacy_client_secret_and_accepts_scoped_access_token():
    from flask import Flask, g, jsonify

    from fraudlens.security import require_producer

    sessions = init_database("sqlite:///:memory:")
    client_id, client_secret = create_producer_credential(
        sessions,
        tenant_slug="default",
        name="production OAuth guard producer",
    )
    token = issue_producer_access_token(
        sessions,
        client_id=client_id,
        client_secret=client_secret,
        requested_scopes=["transactions:write"],
    )["access_token"]

    app = Flask(__name__)
    app.config["FRAUDLENS_SETTINGS"] = Settings(environment="production")
    app.extensions["fraudlens_session_factory"] = sessions

    @require_producer
    def protected():
        return jsonify({"producer_id": g.producer["public_id"]}), 200

    with app.test_request_context(
        "/api/transactions",
        headers={"Authorization": f"Bearer {client_secret}"},
    ):
        rejected = protected()
        assert rejected[1] == 401

    with app.test_request_context(
        "/api/transactions",
        headers={"Authorization": f"Bearer {token}"},
    ):
        accepted = protected()
        assert accepted[1] == 200
