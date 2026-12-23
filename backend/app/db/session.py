"""Database engine, URL hardening, pooling, and safe readiness diagnostics."""

import logging
import re
from dataclasses import dataclass
from typing import Generator, Tuple
from urllib.parse import parse_qsl, quote, unquote, urlencode, urlsplit, urlunsplit

from fastapi import HTTPException, status
from sqlalchemy import create_engine, inspect, text
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session, sessionmaker

from app.core.config import get_settings

logger = logging.getLogger("cybersentinel.database")

REQUIRED_CORE_TABLES: Tuple[str, ...] = (
    "profiles",
    "organizations",
    "organization_members",
    "incidents",
)

_CREDENTIAL_URI_RE = re.compile(r"([a-zA-Z][a-zA-Z0-9+.-]*://)([^:@/\s]+):([^/\s]+)@")
_KEY_SECRET_RE = re.compile(r"(password\s*=\s*)([^\s;]+)", re.IGNORECASE)


def redact_db_secrets(value: str) -> str:
    """Strip credentials/passwords from database URLs or driver error messages."""
    sanitized = _CREDENTIAL_URI_RE.sub(r"\1***:***@", value)
    return _KEY_SECRET_RE.sub(r"\1***", sanitized)


def describe_database_target(database_url: str | None) -> str:
    """Return a non-secret summary (scheme, host, port, db, sslmode) for server logs."""
    if not database_url or not database_url.strip():
        return "unconfigured"
    try:
        parsed = urlsplit(normalize_database_url(database_url) or "")
        params = dict(parse_qsl(parsed.query, keep_blank_values=True))
        sslmode = params.get("sslmode", "default")
        host = parsed.hostname or "unknown-host"
        port = parsed.port or "default"
        db_name = parsed.path.lstrip("/") or "default"
        return f"{parsed.scheme}://{host}:{port}/{db_name} (sslmode={sslmode})"
    except Exception:
        return "invalid-url"


def _is_supabase_host(hostname: str | None) -> bool:
    if not hostname:
        return False
    lower = hostname.lower()
    return lower.endswith(".supabase.co") or lower.endswith(".supabase.com")


def _encode_userinfo_if_needed(raw_url: str) -> str:
    """Safely percent-encode unencoded special characters (e.g. @, #) in DB passwords."""
    if "://" not in raw_url:
        return raw_url
    scheme, remainder = raw_url.split("://", 1)
    last_at = remainder.rfind("@")
    if last_at == -1:
        return raw_url
    # Locate the path delimiter after the host portion so literal / in passwords stay intact
    slash_idx = remainder.find("/", last_at)
    if slash_idx == -1:
        authority, tail = remainder, ""
    else:
        authority, tail = remainder[:slash_idx], remainder[slash_idx:]

    userinfo, hostport = authority.rsplit("@", 1)
    if ":" not in userinfo:
        return raw_url
    username, password = userinfo.split(":", 1)
    encoded_user = quote(unquote(username), safe=".-_~")
    encoded_pass = quote(unquote(password), safe="")
    return f"{scheme}://{encoded_user}:{encoded_pass}@{hostport}{tail}"


def normalize_database_url(database_url: str | None) -> str | None:
    """Normalize PostgreSQL URIs to psycopg v3 and enforce TLS for Supabase hosts."""
    if not database_url:
        return None
    cleaned = database_url.strip().strip('"').strip("'")
    if not cleaned:
        return None

    cleaned = _encode_userinfo_if_needed(cleaned)
    parsed = urlsplit(cleaned)
    scheme = parsed.scheme.lower()
    if scheme in {
        "postgres",
        "postgresql",
        "postgresql+psycopg2",
        "postgresql+asyncpg",
        "postgresql+pg8000",
    }:
        scheme = "postgresql+psycopg"

    query_items = parse_qsl(parsed.query, keep_blank_values=True)
    param_keys = {k.lower() for k, _ in query_items}
    if (
        scheme == "postgresql+psycopg"
        and _is_supabase_host(parsed.hostname)
        and "sslmode" not in param_keys
    ):
        query_items.append(("sslmode", "require"))

    rebuilt_query = urlencode(query_items)
    return urlunsplit((scheme, parsed.netloc, parsed.path, rebuilt_query, parsed.fragment))


def classify_db_error(exc: Exception) -> str:
    """Map a database exception to a safe coarse diagnostic code without secrets."""
    raw = str(exc).lower()
    orig = getattr(exc, "orig", None)
    sqlstate = getattr(orig, "sqlstate", None) or getattr(orig, "pgcode", None)

    if sqlstate == "28P01" or "password authentication failed" in raw:
        return "auth_failed"
    if sqlstate == "42P01" or "undefinedtable" in raw:
        return "missing_schema"
    if "network is unreachable" in raw or "cannot assign requested address" in raw:
        return "ipv6_unreachable"
    if (
        "could not translate host name" in raw
        or "name or service not known" in raw
        or "nodename nor servname" in raw
        or "getaddrinfo failed" in raw
    ):
        return "dns_error"
    if "ssl" in raw and ("required" in raw or "certificate" in raw or "handshake" in raw):
        return "ssl_required"
    if "timeout" in raw or "timed out" in raw:
        return "timeout"
    if "connection refused" in raw:
        return "connection_refused"
    if "host is unreachable" in raw or "no route to host" in raw:
        return "host_unreachable"
    if "prepared statement" in raw:
        return "pooler_prepared_statement"
    return "unreachable"


@dataclass(frozen=True)
class DatabaseReadiness:
    """Non-secret snapshot of database connectivity and core schema readiness."""

    database: str  # "connected" | "not_configured" | "unreachable"
    detail: str  # safe coarse code
    schema_status: str  # "ready" | "incomplete" | "unknown"
    missing_tables: Tuple[str, ...] = ()


def create_db_engine(database_url: str | None) -> Engine | None:
    """Create a hardened SQLAlchemy engine (psycopg v3 + Supabase Session Pooler)."""
    if not database_url or not database_url.strip():
        return None

    try:
        normalized = normalize_database_url(database_url)
    except Exception as exc:
        logger.error("Invalid DATABASE_URL format: %s", redact_db_secrets(str(exc)))
        return None

    if not normalized:
        return None

    connect_args: dict[str, object] = {}
    pool_kwargs: dict[str, object] = {"pool_pre_ping": True, "future": True}

    if normalized.startswith("postgresql+psycopg://"):
        parsed = urlsplit(normalized)
        connect_args = {
            "connect_timeout": 6,
            "keepalives": 1,
            "keepalives_idle": 30,
            "keepalives_interval": 10,
            "keepalives_count": 5,
        }
        # Supabase Transaction Pooler (:6543) does not support server-side prepared statements.
        if parsed.port == 6543:
            connect_args["prepare_threshold"] = None
            logger.warning(
                "DATABASE_URL uses port 6543 (transaction pooler); disabled psycopg "
                "prepared statements. Supabase Session Pooler on port 5432 is recommended."
            )
        pool_kwargs.update(
            {
                "pool_size": 5,
                "max_overflow": 5,
                "pool_timeout": 10,
                "pool_recycle": 300,
            }
        )

    try:
        return create_engine(normalized, connect_args=connect_args, **pool_kwargs)
    except Exception as exc:
        logger.error(
            "Failed to initialize SQLAlchemy engine for %s: %s (%s)",
            describe_database_target(database_url),
            type(exc).__name__,
            redact_db_secrets(str(exc)),
        )
        return None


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


def check_database_readiness(target_engine: Engine | None = None) -> DatabaseReadiness:
    """Safely verify SELECT 1 connectivity and required core table presence."""
    active_engine = target_engine if target_engine is not None else engine
    if active_engine is None:
        if _settings.DATABASE_URL and _settings.DATABASE_URL.strip():
            return DatabaseReadiness(
                database="unreachable",
                detail="invalid_url",
                schema_status="unknown",
            )
        return DatabaseReadiness(
            database="not_configured",
            detail="unconfigured",
            schema_status="unknown",
        )

    try:
        with active_engine.connect() as connection:
            connection.execute(text("SELECT 1"))
            dialect = connection.dialect.name
            if dialect == "postgresql":
                rows = connection.execute(
                    text(
                        "SELECT table_name FROM information_schema.tables "
                        "WHERE table_schema = 'public' AND table_name = ANY(:names)"
                    ),
                    {"names": list(REQUIRED_CORE_TABLES)},
                ).scalars()
                present = set(rows)
            else:
                present = set(inspect(connection).get_table_names())

            missing = tuple(t for t in REQUIRED_CORE_TABLES if t not in present)
            if missing:
                logger.warning(
                    "Database connected (%s) but missing required tables: %s",
                    active_engine.dialect.name,
                    ", ".join(missing),
                )
                return DatabaseReadiness(
                    database="connected",
                    detail="missing_schema",
                    schema_status="incomplete",
                    missing_tables=missing,
                )

            return DatabaseReadiness(
                database="connected",
                detail="ok",
                schema_status="ready",
            )
    except Exception as exc:
        code = classify_db_error(exc)
        logger.error(
            "Database readiness check failed (%s) target=%s error=%s: %s",
            code,
            describe_database_target(_settings.DATABASE_URL),
            type(exc).__name__,
            redact_db_secrets(str(exc)),
        )
        return DatabaseReadiness(
            database="unreachable",
            detail=code,
            schema_status="unknown",
        )


def check_database_health() -> str:
    """Probe the configured database or report unconfigured."""
    return check_database_readiness().database
