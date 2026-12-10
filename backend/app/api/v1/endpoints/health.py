"""Health-check endpoint for service readiness and frontend connectivity."""

from fastapi import APIRouter, Depends

from app.core.config import Settings, get_settings
from app.schemas.health import HealthResponse
from app.services.health_service import build_health_report

router = APIRouter(tags=["Health"])


@router.get(
    "/health",
    response_model=HealthResponse,
    summary="Verify backend API health and readiness",
)
def get_health(settings: Settings = Depends(get_settings)) -> HealthResponse:
    """Return current backend health, runtime metadata, and component status."""
    return build_health_report(settings)
