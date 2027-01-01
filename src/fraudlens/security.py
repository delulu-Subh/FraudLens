"""Authentication and authorization primitives for the web application."""

from __future__ import annotations

import hmac
import re
from functools import wraps

from flask import current_app, jsonify, request
from flask_login import current_user
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from werkzeug.exceptions import abort
from werkzeug.security import generate_password_hash

from fraudlens.storage import User

ROLE_NAMES = {
    "fraud_analyst", "senior_investigator", "ml_engineer", "security_admin", "auditor"
}
DASHBOARD_ROLES = ROLE_NAMES
CASE_READ_ROLES = {"fraud_analyst", "senior_investigator", "security_admin", "auditor"}
CASE_REVIEW_ROLES = {"fraud_analyst", "senior_investigator", "security_admin"}
BATCH_SCORE_ROLES = {"fraud_analyst", "senior_investigator", "ml_engineer", "security_admin"}


def create_local_user(session_factory, *, username: str, password: str, role: str) -> None:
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
        session.add(User(
            username=username,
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
            if current_user.role not in allowed:
                abort(403)
            return view(*args, **kwargs)
        return wrapped
    return decorator


def require_api_token(view):
    """Require the configured machine credential for transaction ingestion."""
    @wraps(view)
    def wrapped(*args, **kwargs):
        expected = current_app.config["FRAUDLENS_SETTINGS"].api_token
        if not expected:
            return jsonify({"error": "Scoring API credentials are not configured.", "code": "API_AUTH_UNAVAILABLE"}), 503
        scheme, separator, supplied = request.headers.get("Authorization", "").partition(" ")
        if not separator or scheme.lower() != "bearer" or not hmac.compare_digest(supplied.strip(), expected):
            return jsonify({"error": "Authentication required.", "code": "UNAUTHORIZED"}), 401
        return view(*args, **kwargs)
    return wrapped
