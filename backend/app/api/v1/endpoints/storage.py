"""Private storage signed-URL endpoints for evidence and reports buckets."""

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy.orm import Session

from app.api.deps import OrgContext, get_org_context
from app.core.config import Settings, get_settings
from app.db.session import require_db
from app.schemas.storage import SignedUrlRequest, SignedUrlResponse
from app.services.audit_service import record_audit_event
from app.services.supabase_storage import (
    build_org_scoped_path,
    create_short_lived_signed_url,
)

router = APIRouter(prefix="/storage", tags=["Private Storage"])


@router.post("/signed-url", response_model=SignedUrlResponse)
def issue_signed_storage_url(
    request: Request,
    payload: SignedUrlRequest,
    ctx: OrgContext = Depends(get_org_context),
    db: Session = Depends(require_db),
    settings: Settings = Depends(get_settings),
) -> SignedUrlResponse:
    """Issue a short-lived signed URL scoped to the caller's organization and role."""
    if payload.action == "upload" and ctx.role not in {"administrator", "soc_analyst"}:
        record_audit_event(
            db,
            organization_id=ctx.organization.id,
            actor_id=ctx.user_id,
            action="STORAGE_UPLOAD_DENIED",
            resource_type="storage_object",
            outcome="denied",
            ip_address=request.client.host if request.client else None,
            metadata={"bucket": payload.bucket, "role": ctx.role},
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Viewers cannot upload files to private storage buckets.",
        )

    scoped_path = build_org_scoped_path(ctx.organization.id, payload.object_path)
    signed_url = create_short_lived_signed_url(
        settings=settings,
        bucket=payload.bucket,
        scoped_path=scoped_path,
        action=payload.action,
    )

    record_audit_event(
        db,
        organization_id=ctx.organization.id,
        actor_id=ctx.user_id,
        action=f"STORAGE_SIGNED_URL_{payload.action.upper()}",
        resource_type="storage_object",
        ip_address=request.client.host if request.client else None,
        metadata={"bucket": payload.bucket, "scoped_path": scoped_path},
    )

    return SignedUrlResponse(
        bucket=payload.bucket,
        organization_id=ctx.organization.id,
        scoped_path=scoped_path,
        action=payload.action,
        expires_in_seconds=settings.SIGNED_URL_TTL_SECONDS,
        signed_url=signed_url,
    )
