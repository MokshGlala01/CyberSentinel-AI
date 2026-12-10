"""Database engine and session management."""

from typing import Generator

from fastapi import HTTPException, status
from sqlalchemy import create_engine, text
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session, sessionmaker

from app.core.config import get_settings


def normalize_database_url(database_url: str | None) -> str | None:
    """Normalize postgresql:// URIs to use the psycopg v3 SQLAlchemy dialect."""
    if not database_url:
        return None
    cleaned = database_url.strip()
    if not cleaned:
        return None
    if cleaned.startswith("postgres://"):
        return "postgresql+psycopg://" + cleaned[len("postgres://") :]
    if cleaned.startswith("postgresql://"):
        return "postgresql+psycopg://" + cleaned[len("postgresql://") :]
    return cleaned


def create_db_engine(database_url: str | None) -> Engine | None:
    """Create a SQLAlchemy engine when a DATABASE_URL is configured."""
    normalized = normalize_database_url(database_url)
    if not normalized:
        return None

    connect_args = {}
    if normalized.startswith("postgresql+psycopg://"):
        connect_args = {"connect_timeout": 3}

    return create_engine(
        normalized,
        pool_pre_ping=True,
        future=True,
        connect_args=connect_args,
    )


_settings = get_settings()
engine: Engine | None = create_db_engine(_settings.DATABASE_URL)
SessionLocal = (
    sessionmaker(autocommit=False, autoflush=False, bind=engine)
    if engine is not None
    else None
)


def get_db() -> Generator[Session | None, None, None]:
    """Yield a SQLAlchemy session if the database is configured."""
    if SessionLocal is None:
        yield None
        return

    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def require_db() -> Generator[Session, None, None]:
    """Yield an active SQLAlchemy session or raise 503 when DB is unconfigured."""
    if SessionLocal is None:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Database is not configured.",
        )

    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def check_database_health() -> str:
    """Probe the configured database or report unconfigured."""
    if engine is None:
        return "not_configured"
    try:
        with engine.connect() as connection:
            connection.execute(text("SELECT 1"))
        return "connected"
    except Exception:
        return "unreachable"
