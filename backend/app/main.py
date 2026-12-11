"""FastAPI application entrypoint for CyberSentinel AI."""

from contextlib import asynccontextmanager
from typing import AsyncIterator

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api.v1.router import api_router
from app.core.config import Settings, get_settings
from app.core.exceptions import register_exception_handlers
from app.core.logging import configure_logging
from app.core.rate_limit import RateLimitMiddleware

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
        RateLimitMiddleware,
        enabled=resolved_settings.RATE_LIMIT_ENABLED,
        max_requests=resolved_settings.RATE_LIMIT_REQUESTS,
        window_seconds=resolved_settings.RATE_LIMIT_WINDOW_SECONDS,
    )

    application.add_middleware(
        CORSMiddleware,
        allow_origins=resolved_settings.CORS_ORIGINS,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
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
