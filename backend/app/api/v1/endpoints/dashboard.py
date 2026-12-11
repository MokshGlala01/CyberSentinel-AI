"""API-driven, database-derived SIEM dashboard analytics endpoint."""

from typing import Literal

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.api.deps import OrgContext, get_org_context
from app.db.session import require_db
from app.schemas.dashboard import DashboardMetricsResponse
from app.services.dashboard_service import build_dashboard_metrics

router = APIRouter(tags=["Dashboard"])


@router.get(
    "/dashboard",
    response_model=DashboardMetricsResponse,
    summary="Get organization-scoped SIEM dashboard metrics",
)
def get_dashboard_metrics(
    dataset_mode: Literal["live", "imported", "synthetic"] = Query(
        default="live",
        description=(
            "Strictly isolate live monitoring records from imported logs "
            "or synthetic demo events."
        ),
    ),
    ctx: OrgContext = Depends(get_org_context),
    db: Session = Depends(require_db),
) -> DashboardMetricsResponse:
    """Compute actual database-derived totals, trends, and severity counts."""
    return build_dashboard_metrics(
        db,
        organization_id=ctx.organization.id,
        dataset_mode=dataset_mode,
    )
