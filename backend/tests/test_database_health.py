"""Unit tests for SQLAlchemy/psycopg v3 URL normalization, pooling, and DB readiness."""

import logging
from pathlib import Path

from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, text
from sqlalchemy.exc import OperationalError

from app.core.config import Settings, get_settings
from app.core.exceptions import register_exception_handlers
from app.db.session import (
    REQUIRED_CORE_TABLES,
    check_database_readiness,
    classify_db_error,
    create_db_engine,
    describe_database_target,
    normalize_database_url,
    redact_db_secrets,
)
from app.main import create_app


def test_normalize_database_url_forces_psycopg_and_supabase_ssl() -> None:
    """Ensure legacy drivers normalize to psycopg v3 and Supabase hosts enforce TLS."""
    raw_pg = "postgres://postgres.demo:s3cret@aws-0-ap-south-1.pooler.supabase.com:5432/postgres"
    norm_pg = normalize_database_url(raw_pg)
    assert norm_pg is not None
    assert norm_pg.startswith("postgresql+psycopg://")
    assert "sslmode=require" in norm_pg

    for legacy_scheme in (
        "postgresql://",
        "postgresql+psycopg2://",
        "postgresql+asyncpg://",
        "postgresql+pg8000://",
    ):
        url = f"{legacy_scheme}user:pw@db.example.supabase.co:5432/postgres"
        out = normalize_database_url(url)
        assert out is not None
        assert out.startswith("postgresql+psycopg://")
        assert "sslmode=require" in out

    explicit = (
        "postgresql://user:pw@aws-0-ap-south-1.pooler.supabase.com:5432/postgres"
        "?sslmode=verify-full"
    )
    out_explicit = normalize_database_url(explicit)
    assert out_explicit is not None
    assert "sslmode=verify-full" in out_explicit
    assert out_explicit.count("sslmode=") == 1


def test_secret_redaction_and_safe_target_description() -> None:
    """Never leak passwords in diagnostic logs or target descriptions."""
    secret_url = (
        "postgresql+psycopg://postgres.proj:UltraSecretPass123"
        "@aws-0-ap-south-1.pooler.supabase.com:5432/postgres"
    )
    target = describe_database_target(secret_url)
    assert "UltraSecretPass123" not in target
    assert "aws-0-ap-south-1.pooler.supabase.com:5432/postgres" in target
    assert "sslmode=require" in target

    redacted = redact_db_secrets(
        f"connection failed for {secret_url} password=AnotherSecret"
    )
    assert "UltraSecretPass123" not in redacted
    assert "AnotherSecret" not in redacted
    assert "***:***" in redacted


def test_create_db_engine_session_vs_transaction_pooler() -> None:
    """Verify pool_pre_ping, pool_recycle, and port 6543 prepared statement guard."""
    session_engine = create_db_engine(
        "postgresql://postgres.proj:pw@aws-0-ap-south-1.pooler.supabase.com:5432/postgres"
    )
    assert session_engine is not None
    assert session_engine.dialect.driver == "psycopg"
    assert session_engine.pool._pre_ping is True  # type: ignore[attr-defined]
    assert session_engine.pool._recycle == 300  # type: ignore[attr-defined]
    session_engine.dispose()

    tx_engine = create_db_engine(
        "postgresql://postgres.proj:pw@aws-0-ap-south-1.pooler.supabase.com:6543/postgres"
    )
    assert tx_engine is not None
    assert tx_engine.dialect.driver == "psycopg"
    tx_engine.dispose()


def test_classify_db_error_codes() -> None:
    """Map representative PostgreSQL / network exceptions to safe diagnostic codes."""
    assert (
        classify_db_error(RuntimeError("connection failed: Network is unreachable"))
        == "ipv6_unreachable"
    )
    assert (
        classify_db_error(RuntimeError("could not translate host name"))
        == "dns_error"
    )
    assert (
        classify_db_error(RuntimeError("FATAL: password authentication failed"))
        == "auth_failed"
    )
    assert (
        classify_db_error(RuntimeError("SSL connection is required"))
        == "ssl_required"
    )
    assert classify_db_error(RuntimeError("connection timeout expired")) == "timeout"
    assert (
        classify_db_error(RuntimeError("prepared statement already exists"))
        == "pooler_prepared_statement"
    )


def test_check_database_readiness_detects_missing_and_complete_schema(
    tmp_path: Path,
) -> None:
    """Verify SELECT 1 readiness check detects incomplete core schema cleanly."""
    db_path = tmp_path / "readiness.db"
    test_engine = create_engine(f"sqlite:///{db_path}")

    empty = check_database_readiness(test_engine)
    assert empty.database == "connected"
    assert empty.detail == "missing_schema"
    assert empty.schema_status == "incomplete"
    assert set(empty.missing_tables) == set(REQUIRED_CORE_TABLES)

    with test_engine.begin() as conn:
        for table_name in REQUIRED_CORE_TABLES:
            conn.execute(text(f"CREATE TABLE {table_name} (id TEXT PRIMARY KEY)"))

    ready = check_database_readiness(test_engine)
    assert ready.database == "connected"
    assert ready.detail == "ok"
    assert ready.schema_status == "ready"
    assert ready.missing_tables == ()
    test_engine.dispose()


def test_health_endpoint_exposes_safe_db_detail_and_schema_status() -> None:
    """Health response keeps API ok and exposes coarse DB & schema fields."""
    settings = Settings(DATABASE_URL=None, SUPABASE_URL=None, SUPABASE_SECRET_KEY=None)
    app = create_app(settings)
    app.dependency_overrides[get_settings] = lambda: settings
    client = TestClient(app)

    res = client.get("/api/v1/health")
    assert res.status_code == 200
    checks = res.json()["checks"]
    assert checks["api"] == "ok"
    assert checks["database"] in {"connected", "not_configured", "unreachable"}
    assert "database_detail" in checks
    assert "schema_status" in checks


def test_sqlalchemy_exception_handler_redacts_secrets_in_logs(caplog) -> None:
    """Ensure SQLAlchemyError logs redact credentials and return safe JSON."""
    mini = FastAPI()
    register_exception_handlers(mini)

    @mini.get("/boom")
    def boom() -> dict[str, str]:
        raise OperationalError(
            "SELECT 1",
            {},
            RuntimeError(
                "connection failed for postgresql://postgres:TopSecretPw@db.host:5432/postgres"
            ),
        )

    client = TestClient(mini, raise_server_exceptions=False)
    with caplog.at_level(logging.ERROR, logger="cybersentinel.errors"):
        res = client.get("/boom")

    assert res.status_code == 500
    assert res.json() == {
        "error": "database_error",
        "detail": "A database operation failed.",
    }
    assert "TopSecretPw" not in caplog.text
    assert "***:***" in caplog.text


def test_normalize_database_url_handles_special_chars_without_double_encoding() -> None:
    """Encode raw @ and # in passwords once without double-encoding %40/%23."""
    raw = (
        "postgresql://postgres.proj:p@ss#word"
        "@aws-0-ap-south-1.pooler.supabase.com:5432/postgres"
    )
    norm = normalize_database_url(raw)
    assert norm == (
        "postgresql+psycopg://postgres.proj:p%40ss%23word"
        "@aws-0-ap-south-1.pooler.supabase.com:5432/postgres?sslmode=require"
    )
    assert "p@ss#word" not in describe_database_target(raw)
    assert "aws-0-ap-south-1.pooler.supabase.com:5432/postgres" in describe_database_target(
        raw
    )

    already_encoded = (
        "postgresql://postgres.proj:p%40ss%23word"
        "@aws-0-ap-south-1.pooler.supabase.com:5432/postgres"
    )
    assert normalize_database_url(already_encoded) == norm

    redacted = redact_db_secrets(f"error connecting to {raw}")
    assert "p@ss#word" not in redacted
    assert "***:***" in redacted


def test_production_env_vars_override_development_defaults(monkeypatch) -> None:
    """Ensure OS environment variables override development defaults and .env values."""
    monkeypatch.setenv("ENVIRONMENT", "production")
    monkeypatch.setenv("DEBUG", "false")
    monkeypatch.setenv(
        "CORS_ORIGINS", "https://cyber-sentinel-ai-phi.vercel.app/"
    )
    monkeypatch.setenv(
        "DATABASE_URL",
        "postgresql://postgres.proj:pw@aws-0-ap-south-1.pooler.supabase.com:5432/postgres",
    )
    settings = Settings(_env_file=None)
    assert settings.ENVIRONMENT == "production"
    assert settings.DEBUG is False
    assert settings.CORS_ORIGINS == ["https://cyber-sentinel-ai-phi.vercel.app"]
    assert normalize_database_url(settings.DATABASE_URL) is not None
