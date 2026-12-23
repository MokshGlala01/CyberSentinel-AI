"""FastAPI application entrypoint for CyberSentinel AI."""

import logging
from contextlib import asynccontextmanager
from typing import AsyncIterator, Callable

from fastapi import FastAPI, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from starlette.middleware.base import BaseHTTPMiddleware

from app.api.v1.router import api_router
from app.core.config import Settings, get_settings
from app.core.exceptions import register_exception_handlers
from app.core.logging import configure_logging
from app.core.rate_limit import RateLimitMiddleware
from app.db.session import check_database_readiness, describe_database_target

_startup_logger = logging.getLogger("cybersentinel.startup")


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    """Attach hardened defensive HTTP security headers to all API responses."""

    def __init__(self, app, *, enable_hsts: bool = False) -> None:
        super().__init__(app)
        self.enable_hsts = enable_hsts

    async def dispatch(
        self, request: Request, call_next: Callable[[Request], Response]
    ) -> Response:
        response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
        response.headers.setdefault(
            "Permissions-Policy", "camera=(), microphone=(), geolocation=()"
        )
        response.headers.setdefault("Cross-Origin-Opener-Policy", "same-origin")
        if self.enable_hsts:
            response.headers.setdefault(
                "Strict-Transport-Security", "max-age=31536000; includeSubDomains"
            )
        return response

OPENAPI_TAGS = [
    {"name": "Health", "description": "Service and database readiness checks"},
    {"name": "Authentication", "description": "Supabase JWT verification & user profiles"},
    {"name": "Organizations", "description": "Multi-tenant RBAC membership management"},
    {"name": "Dashboard", "description": "Database-derived SIEM analytics & posture metrics"},
    {
        "name": "SIEM Security Events",
        "description": "Multi-format log import, normalization, deduplication, search & CSV export",
    },
    {
        "name": "SOC Operations",
        "description": (
            "Assets, sensor agents, alerts, incidents, notifications, "
            "integrations & audit logs"
        ),
    },
    {"name": "Private Storage", "description": "Short-lived signed URLs for private buckets"},
]


@asynccontextmanager
async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
    """Run startup and shutdown lifecycle hooks."""
    settings = get_settings()
    configure_logging(settings.LOG_LEVEL)
    supabase_configured = bool(
        settings.SUPABASE_URL and settings.effective_supabase_secret_key
    )
    readiness = check_database_readiness()
    _startup_logger.info(
        "Startup diagnostics: env=%s prefix=%s cors_origins=%s supabase_configured=%s "
        "db_target=%s database=%s db_detail=%s schema=%s",
        settings.ENVIRONMENT,
        settings.API_V1_PREFIX,
        settings.CORS_ORIGINS,
        supabase_configured,
        describe_database_target(settings.DATABASE_URL),
        readiness.database,
        readiness.detail,
        readiness.schema_status,
    )
    if readiness.missing_tables:
        _startup_logger.warning(
            "Missing required database tables: %s",
            ", ".join(readiness.missing_tables),
        )
    yield


def create_app(settings: Settings | None = None) -> FastAPI:
    """Create and configure the FastAPI application instance."""
    resolved_settings = settings or get_settings()

    application = FastAPI(
        title=resolved_settings.APP_NAME,
        version=resolved_settings.APP_VERSION,
        description=(
            "CyberSentinel AI — An Intelligent Cybersecurity Threat Detection, "
            "Incident Response and Digital Forensics Framework."
        ),
        openapi_tags=OPENAPI_TAGS,
        docs_url="/docs",
        redoc_url="/redoc",
        lifespan=lifespan,
    )

    register_exception_handlers(application)

    application.add_middleware(
        SecurityHeadersMiddleware,
        enable_hsts=(resolved_settings.ENVIRONMENT.lower() == "production"),
    )

    application.add_middleware(
        RateLimitMiddleware,
        enabled=resolved_settings.RATE_LIMIT_ENABLED,
        max_requests=resolved_settings.RATE_LIMIT_REQUESTS,
        window_seconds=resolved_settings.RATE_LIMIT_WINDOW_SECONDS,
        trust_proxy_headers=resolved_settings.TRUST_PROXY_HEADERS,
    )

    application.add_middleware(
        CORSMiddleware,
        allow_origins=resolved_settings.CORS_ORIGINS,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=[
            "Authorization",
            "Content-Type",
            "Accept",
            "Cache-Control",
            "Pragma",
            "X-Organization-Id",
            "X-CyberSentinel-Signature",
            "X-CyberSentinel-Event",
            "X-CyberSentinel-Idempotency-Key",
        ],
    )

    application.include_router(api_router, prefix=resolved_settings.API_V1_PREFIX)

    @application.get("/", tags=["Root"], summary="API service metadata")
    def read_root() -> dict[str, str]:
        """Return basic service info and health endpoint location."""
        return {
            "service": resolved_settings.APP_NAME,
            "version": resolved_settings.APP_VERSION,
            "health": f"{resolved_settings.API_V1_PREFIX}/health",
            "docs": "/docs",
        }

    return application


app = create_app()
