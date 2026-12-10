"""Database engine and session management."""

from typing import Generator

from sqlalchemy import create_engine, text
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session, sessionmaker

from app.core.config import get_settings


def create_db_engine(database_url: str | None) -> Engine | None:
    """Create a SQLAlchemy engine when a DATABASE_URL is configured."""
    if not database_url:
        return None
    return create_engine(
        database_url,
        pool_pre_ping=True,
        future=True,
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


def check_database_health() -> str:
    """Probe the configured database or report unconfigured in Phase 1."""
    if engine is None:
        return "not_configured"
    try:
        with engine.connect() as connection:
            connection.execute(text("SELECT 1"))
        return "connected"
    except Exception:
        return "unreachable"
