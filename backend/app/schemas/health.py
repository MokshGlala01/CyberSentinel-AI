"""Health check response schemas."""

from typing import Dict, Literal

from pydantic import BaseModel, Field


class HealthChecks(BaseModel):
    """Component-level readiness statuses."""

    api: Literal["ok"] = "ok"
    database: str = Field(
        ...,
        description="Database connectivity state (connected, not_configured, or unreachable).",
    )
    database_detail: str = Field(
        default="ok",
        description=(
            "Safe non-secret database diagnostic code (ok, unconfigured, ipv6_unreachable, "
            "dns_error, auth_failed, ssl_required, timeout, connection_refused, "
            "missing_schema, invalid_url, or unreachable)."
        ),
    )
    schema_status: str = Field(
        default="unknown",
        description="Core schema table status (ready, incomplete, or unknown).",
    )


class HealthResponse(BaseModel):
    """Structured response payload for GET /api/v1/health."""

    status: Literal["healthy", "degraded"]
    service: str
    version: str
    phase: str
    environment: str
    timestamp: str
    uptime_seconds: float
    python_version: str
    checks: HealthChecks
    planned_modules: Dict[str, str]
