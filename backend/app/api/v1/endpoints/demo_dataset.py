"""Administrator-only endpoints for idempotent synthetic demo dataset seeding & reset."""

from typing import Dict

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, ConfigDict
from sqlalchemy.orm import Session

from app.api.deps import OrgContext, get_org_context, require_roles
from app.db.session import require_db
from app.services.demo_dataset_service import (
    get_demo_dataset_status,
    reset_organization_demo_dataset,
    seed_organization_demo_dataset,
)

router = APIRouter(prefix="/demo-dataset", tags=["Demo Dataset"])


class DemoDatasetResetRequest(BaseModel):
    """Explicit confirmation payload required to purge synthetic rows."""

    model_config = ConfigDict(extra="forbid")

    confirm: bool


@router.get("/status")
def read_demo_dataset_status(
    ctx: OrgContext = Depends(get_org_context),
    db: Session = Depends(require_db),
) -> Dict[str, object]:
    """Return actual DB row counts comparing synthetic vs. live records."""
    return get_demo_dataset_status(db, organization_id=ctx.organization.id)


@router.post("/seed", status_code=status.HTTP_201_CREATED)
def seed_full_demo_dataset(
    request: Request,
    ctx: OrgContext = Depends(require_roles("administrator")),
    db: Session = Depends(require_db),
) -> Dict[str, object]:
    """Idempotently load the complete isolated synthetic dataset for the active org."""
    return seed_organization_demo_dataset(
        db,
        organization_id=ctx.organization.id,
        actor_id=ctx.user_id,
        ip_address=request.client.host if request.client else None,
    )


@router.post("/reset")
def reset_full_demo_dataset(
    request: Request,
    payload: DemoDatasetResetRequest,
    ctx: OrgContext = Depends(require_roles("administrator")),
    db: Session = Depends(require_db),
) -> Dict[str, object]:
    """Remove ONLY synthetic records belonging to the active organization."""
    if not payload.confirm:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Confirmation (confirm=true) is required to reset synthetic data.",
        )
    return reset_organization_demo_dataset(
        db,
        organization_id=ctx.organization.id,
        actor_id=ctx.user_id,
        ip_address=request.client.host if request.client else None,
    )
