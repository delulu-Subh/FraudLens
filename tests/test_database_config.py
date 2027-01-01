from __future__ import annotations

import pytest

from fraudlens.config import Settings


def test_production_migration_connection_uses_a_distinct_login_for_same_database():
    settings = Settings(
        environment="production",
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
