"""Authentication and authorization primitives for the web application."""

from __future__ import annotations

import re
from functools import wraps

from flask import current_app, g, jsonify, request
from flask_login import current_user
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from werkzeug.exceptions import abort
from werkzeug.security import generate_password_hash

from fraudlens.storage import (
    User,
    authenticate_producer,
    authenticate_producer_access_token,
    get_tenant_id,
)

ROLE_NAMES = {
    "fraud_analyst",
    "senior_investigator",
    "ml_engineer",
    "security_admin",
    "auditor",
    "platform_ml_engineer",
    "platform_security_admin",
}
DASHBOARD_ROLES = ROLE_NAMES
CASE_READ_ROLES = {"fraud_analyst", "senior_investigator", "security_admin", "auditor"}
CASE_REVIEW_ROLES = {"fraud_analyst", "senior_investigator", "security_admin"}
BATCH_SCORE_ROLES = {"fraud_analyst", "senior_investigator", "ml_engineer", "security_admin"}


def create_local_user(session_factory, *, username: str, password: str, role: str, tenant_slug: str = "default") -> None:
    """Create an initial local operator; never store plaintext passwords."""
    username = username.strip().lower()
    if not re.fullmatch(r"[a-z0-9][a-z0-9._-]{2,79}", username):
        raise ValueError("Username must be 3-80 characters using letters, digits, dot, underscore or hyphen.")
    if role not in ROLE_NAMES:
        raise ValueError(f"Role must be one of: {', '.join(sorted(ROLE_NAMES))}.")
    if len(password) < 14:
        raise ValueError("Password must contain at least 14 characters.")
    with session_factory() as session:
        if session.scalar(select(User.id).where(User.username == username)):
            raise ValueError("A user with that username already exists.")
        tenant_id = get_tenant_id(session, tenant_slug)
        session.add(User(
            username=username,
            tenant_id=tenant_id,
            password_hash=generate_password_hash(password, method="scrypt"),
            role=role,
            active=True,
        ))
        try:
            session.commit()
        except IntegrityError as exc:
            session.rollback()
            raise ValueError("A user with that username already exists.") from exc


def require_roles(*roles: str):
    """Reject authenticated users whose assigned role is not authorized."""
    allowed = set(roles)

    def decorator(view):
        @wraps(view)
        def wrapped(*args, **kwargs):
            if not current_user.is_authenticated:
                abort(401)
            if current_user.role not in allowed or current_user.tenant_id is None:
                abort(403)
            return view(*args, **kwargs)
        return wrapped
    return decorator


def producer_rate_limit_key() -> str:
    """Use the authenticated producer identity, never a body-supplied client identifier."""
    producer = getattr(g, "producer", None)
    return f"producer:{producer['public_id']}" if producer else "producer:unauthenticated"


def require_producer(view):
    """Authenticate an individually revocable producer credential."""
    @wraps(view)
    def wrapped(*args, **kwargs):
        scheme, separator, token = request.headers.get("Authorization", "").partition(" ")
        if not separator or scheme.lower() != "bearer":
            return jsonify({"error": "Producer authentication required.", "code": "UNAUTHORIZED"}), 401
        session_factory = current_app.extensions["fraudlens_session_factory"]
        settings = current_app.config["FRAUDLENS_SETTINGS"]
        if settings.environment == "production":
            producer = authenticate_producer_access_token(
                session_factory,
                token.strip(),
                required_scope="transactions:write",
            )
        else:
            # The one-time producer secret remains a local simulator credential.
            # Production accepts only short-lived OAuth2 bearer access tokens.
            producer = authenticate_producer(session_factory, token.strip())
        if producer is None:
            return jsonify({"error": "Producer authentication required.", "code": "UNAUTHORIZED"}), 401
        g.producer = producer
        return view(*args, **kwargs)
    return wrapped



def bind_oidc_identity(
    session_factory,
    *,
    username: str,
    issuer: str,
    subject: str,
) -> None:
    """Bind an existing local account to one verified OIDC issuer/subject pair."""
    username = username.strip().lower()
    issuer = issuer.strip()
    subject = subject.strip()
    if not re.fullmatch(r"https://[^\s]{1,247}", issuer):
        raise ValueError("OIDC issuer must be an HTTPS issuer URL.")
    if not subject or len(subject) > 255:
        raise ValueError("OIDC subject must be 1-255 characters.")
    with session_factory() as session:
        user = session.scalar(select(User).where(User.username == username))
        if user is None:
            raise ValueError("The investigator account must exist before linking OIDC.")
        existing = session.scalar(
            select(User).where(
                User.oidc_issuer == issuer,
                User.oidc_subject == subject,
            )
        )
        if existing is not None and existing.id != user.id:
            raise ValueError("That OIDC identity is already linked to another investigator.")
        if user.oidc_issuer or user.oidc_subject:
            if user.oidc_issuer != issuer or user.oidc_subject != subject:
                raise ValueError("The investigator account is already linked to a different OIDC identity.")
        user.oidc_issuer = issuer
        user.oidc_subject = subject
        try:
            session.commit()
        except IntegrityError as exc:
            session.rollback()
            raise ValueError("That OIDC identity is already linked to another investigator.") from exc
