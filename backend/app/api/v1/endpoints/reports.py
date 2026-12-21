"""REST endpoints for the Phase 10 Report Generation Center (PDF & CSV)."""

from __future__ import annotations

from typing import List, Literal
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import OrgContext, get_org_context, require_roles
from app.core.config import Settings, get_settings
from app.db.session import require_db
from app.models.organization import Profile
from app.models.soc import ReportRecord
from app.schemas.phase10 import (
    ReportGenerateRequest,
    ReportPreviewOut,
    ReportRecordOut,
)
from app.services.evidence_storage import (
    create_expiring_download_token,
    read_private_bytes,
    verify_expiring_download_token,
)
from app.services.report_center_service import (
    _to_report_out,
    build_report_preview,
    generate_report,
)

router = APIRouter(prefix="/reports", tags=["Report Generation Center"])


@router.get("", response_model=List[ReportRecordOut])
def list_reports(
    report_type: str | None = Query(default=None),
    report_format: str | None = Query(default=None, alias="format"),
    dataset_mode: Literal["all", "live", "demo"] = Query(default="all"),
    ctx: OrgContext = Depends(get_org_context),
    db: Session = Depends(require_db),
    settings: Settings = Depends(get_settings),
) -> List[ReportRecordOut]:
    """List generated reports with filtering and freshly signed download links."""
    stmt = select(ReportRecord).where(ReportRecord.organization_id == ctx.organization.id)
    if report_type and report_type != "all":
        stmt = stmt.where(ReportRecord.report_type == report_type)
    if report_format and report_format != "all":
        stmt = stmt.where(ReportRecord.format == report_format)
    if dataset_mode != "all":
        stmt = stmt.where(ReportRecord.is_synthetic.is_(dataset_mode == "demo"))
    rows = db.scalars(stmt.order_by(ReportRecord.created_at.desc()).limit(100)).all()

    results: List[ReportRecordOut] = []
    for row in rows:
        token = create_expiring_download_token(
            settings=settings,
            bucket="reports",
            scoped_path=row.storage_path,
            expires_in_seconds=settings.SIGNED_URL_TTL_SECONDS,
        )
        signed_url = f"{settings.API_V1_PREFIX}/reports/{row.id}/download?token={token}"
        results.append(
            _to_report_out(row, signed_url=signed_url, ttl=settings.SIGNED_URL_TTL_SECONDS)
        )
    return results


@router.post("/generate", response_model=ReportRecordOut, status_code=status.HTTP_201_CREATED)
def generate_report_endpoint(
    request: Request,
    payload: ReportGenerateRequest,
    ctx: OrgContext = Depends(require_roles("administrator", "soc_analyst")),
    db: Session = Depends(require_db),
    settings: Settings = Depends(get_settings),
) -> ReportRecordOut:
    """Generate a PDF (ReportLab) or CSV report stored in private storage."""
    profile = db.get(Profile, ctx.user_id)
    analyst_label = (
        f"{profile.full_name} ({profile.email})" if profile and profile.full_name else ctx.email
    )
    return generate_report(
        db,
        settings,
        organization_id=ctx.organization.id,
        actor_id=ctx.user_id,
        analyst_label=f"{analyst_label} [{ctx.role}]",
        payload=payload,
        ip_address=request.client.host if request.client else None,
    )


@router.get("/{report_id}/preview", response_model=ReportPreviewOut)
def preview_report(
    report_id: UUID,
    ctx: OrgContext = Depends(get_org_context),
    db: Session = Depends(require_db),
) -> ReportPreviewOut:
    """Return structured JSON section preview for a generated report."""
    rec = db.scalar(
        select(ReportRecord).where(
            ReportRecord.id == report_id,
            ReportRecord.organization_id == ctx.organization.id,
        )
    )
    if rec is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Report not found in active organization.",
        )
    return build_report_preview(rec)


@router.get("/{report_id}/download")
def download_report(
    report_id: UUID,
    token: str = Query(..., min_length=10),
    db: Session = Depends(require_db),
    settings: Settings = Depends(get_settings),
) -> Response:
    """Serve a generated PDF/CSV via short-lived HMAC-signed download token."""
    rec = db.scalar(select(ReportRecord).where(ReportRecord.id == report_id))
    if rec is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Report record not found."
        )

    valid = verify_expiring_download_token(
        settings=settings,
        bucket="reports",
        scoped_path=rec.storage_path,
        token=token,
    )
    if not valid:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Invalid or expired signed report download token.",
        )

    content = read_private_bytes(
        settings=settings, bucket="reports", scoped_path=rec.storage_path
    )
    media_type = "text/csv; charset=utf-8" if rec.format == "csv" else "application/pdf"
    filename = f"{(rec.report_code or str(rec.id)).lower()}.{rec.format}"
    return Response(
        content=content,
        media_type=media_type,
        headers={
            "Content-Disposition": f'attachment; filename="{filename}"',
            "X-Content-Type-Options": "nosniff",
            "Cache-Control": "no-store",
        },
    )
