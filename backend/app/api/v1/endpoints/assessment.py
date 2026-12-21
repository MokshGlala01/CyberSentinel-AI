"""REST endpoints for Authorized Vulnerability Assessment, Scan Approval & Report Imports."""

from __future__ import annotations

from typing import Any, Dict, List, Literal
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import OrgContext, get_org_context, require_roles
from app.core.config import Settings, get_settings
from app.db.session import require_db
from app.models.soc import Asset, ReportRecord, ScanJob, VulnerabilityFinding
from app.schemas.phase9 import (
    AssetAuthorizeRequest,
    ScanApprovalRequest,
    ScanJobOut,
    ScanReportImportRequest,
    ScanRequestCreate,
    VulnerabilityFindingDetailOut,
    VulnerabilityReportPdfOut,
    VulnerabilityUpdateRequest,
)
from app.schemas.soc import AssetOut
from app.services.evidence_storage import (
    read_private_bytes,
    verify_expiring_download_token,
)
from app.services.vuln_report_service import generate_vulnerability_pdf_report
from app.services.vuln_service import (
    VulnerabilityAssessmentService,
    _to_scan_job_out,
    _to_vuln_detail,
)

router = APIRouter(prefix="/assessment", tags=["Authorized Vulnerability Assessment"])


@router.post("/assets/{asset_id}/authorize", response_model=AssetOut)
def authorize_asset_for_assessment(
    asset_id: UUID,
    request: Request,
    payload: AssetAuthorizeRequest,
    ctx: OrgContext = Depends(require_roles("administrator")),
    db: Session = Depends(require_db),
) -> AssetOut:
    """Confirm asset ownership & assessment authorization (Administrator only)."""
    return VulnerabilityAssessmentService().authorize_asset(
        db,
        organization_id=ctx.organization.id,
        actor_id=ctx.user_id,
        asset_id=asset_id,
        payload=payload,
        ip_address=request.client.host if request.client else None,
    )


@router.get("/scans", response_model=List[ScanJobOut])
def list_scan_jobs(
    dataset_mode: Literal["live", "demo"] = Query(default="live"),
    ctx: OrgContext = Depends(get_org_context),
    db: Session = Depends(require_db),
) -> List[ScanJobOut]:
    """List scan requests, approval decisions, and imported Nmap/ZAP jobs."""
    rows = db.execute(
        select(ScanJob, Asset.hostname)
        .outerjoin(Asset, ScanJob.asset_id == Asset.id)
        .where(
            ScanJob.organization_id == ctx.organization.id,
            ScanJob.is_synthetic.is_(dataset_mode == "demo"),
        )
        .order_by(ScanJob.created_at.desc())
        .limit(100)
    ).all()
    return [_to_scan_job_out(job, host) for job, host in rows]


@router.post("/scans/request", response_model=ScanJobOut, status_code=status.HTTP_201_CREATED)
def request_assessment_scan(
    request: Request,
    payload: ScanRequestCreate,
    ctx: OrgContext = Depends(require_roles("administrator", "soc_analyst")),
    db: Session = Depends(require_db),
) -> ScanJobOut:
    """Request an assessment check on an explicitly authorized lab/private asset."""
    return VulnerabilityAssessmentService().request_scan(
        db,
        organization_id=ctx.organization.id,
        actor_id=ctx.user_id,
        payload=payload,
        ip_address=request.client.host if request.client else None,
    )


@router.post("/scans/{scan_id}/approve", response_model=ScanJobOut)
def approve_assessment_scan(
    scan_id: UUID,
    request: Request,
    payload: ScanApprovalRequest,
    ctx: OrgContext = Depends(require_roles("administrator")),
    db: Session = Depends(require_db),
) -> ScanJobOut:
    """Approve or reject a queued assessment job (Administrator only)."""
    return VulnerabilityAssessmentService().approve_scan(
        db,
        organization_id=ctx.organization.id,
        actor_id=ctx.user_id,
        scan_id=scan_id,
        payload=payload,
        ip_address=request.client.host if request.client else None,
    )


@router.post("/scans/{scan_id}/execute", response_model=ScanJobOut)
def execute_approved_scan(
    scan_id: UUID,
    request: Request,
    ctx: OrgContext = Depends(require_roles("administrator", "soc_analyst")),
    db: Session = Depends(require_db),
) -> ScanJobOut:
    """Execute an approved safe check (header_inspect / tls_inspect) on allowlisted lab host."""
    return VulnerabilityAssessmentService().execute_safe_check(
        db,
        organization_id=ctx.organization.id,
        actor_id=ctx.user_id,
        scan_id=scan_id,
        ip_address=request.client.host if request.client else None,
    )


@router.post("/import/nmap", status_code=status.HTTP_201_CREATED)
def import_nmap_xml_report(
    request: Request,
    payload: ScanReportImportRequest,
    ctx: OrgContext = Depends(require_roles("administrator", "soc_analyst")),
    db: Session = Depends(require_db),
) -> Dict[str, Any]:
    """Import XXE-safe Nmap -oX XML scan report into authorized findings."""
    job, findings = VulnerabilityAssessmentService().import_nmap_xml(
        db,
        organization_id=ctx.organization.id,
        actor_id=ctx.user_id,
        payload=payload,
        ip_address=request.client.host if request.client else None,
    )
    return {"scan_job": job, "findings_imported": len(findings), "findings": findings}


@router.post("/import/zap", status_code=status.HTTP_201_CREATED)
def import_zap_json_report(
    request: Request,
    payload: ScanReportImportRequest,
    ctx: OrgContext = Depends(require_roles("administrator", "soc_analyst")),
    db: Session = Depends(require_db),
) -> Dict[str, Any]:
    """Import OWASP ZAP JSON scan report into classified vulnerability findings."""
    job, findings = VulnerabilityAssessmentService().import_zap_report(
        db,
        organization_id=ctx.organization.id,
        actor_id=ctx.user_id,
        payload=payload,
        ip_address=request.client.host if request.client else None,
    )
    return {"scan_job": job, "findings_imported": len(findings), "findings": findings}


@router.get("/vulnerabilities", response_model=List[VulnerabilityFindingDetailOut])
def list_assessment_vulnerabilities(
    dataset_mode: Literal["live", "demo"] = Query(default="live"),
    severity: str | None = Query(default=None),
    vuln_status: str | None = Query(default=None, alias="status"),
    discovered_by: str | None = Query(default=None),
    ctx: OrgContext = Depends(get_org_context),
    db: Session = Depends(require_db),
) -> List[VulnerabilityFindingDetailOut]:
    """List vulnerability findings with CVSS, remediation guidance, and lifecycle status."""
    stmt = (
        select(VulnerabilityFinding, Asset.hostname)
        .outerjoin(Asset, VulnerabilityFinding.asset_id == Asset.id)
        .where(
            VulnerabilityFinding.organization_id == ctx.organization.id,
            VulnerabilityFinding.is_synthetic.is_(dataset_mode == "demo"),
        )
    )
    if severity and severity != "all":
        stmt = stmt.where(VulnerabilityFinding.severity == severity.lower())
    if vuln_status and vuln_status != "all":
        stmt = stmt.where(VulnerabilityFinding.status == vuln_status.lower())
    if discovered_by and discovered_by != "all":
        stmt = stmt.where(VulnerabilityFinding.discovered_by == discovered_by.lower())

    rows = db.execute(stmt.order_by(VulnerabilityFinding.discovered_at.desc()).limit(200)).all()
    return [_to_vuln_detail(v, host) for v, host in rows]


@router.patch("/vulnerabilities/{vuln_id}", response_model=VulnerabilityFindingDetailOut)
def update_vulnerability_remediation(
    vuln_id: UUID,
    request: Request,
    payload: VulnerabilityUpdateRequest,
    ctx: OrgContext = Depends(require_roles("administrator", "soc_analyst")),
    db: Session = Depends(require_db),
) -> VulnerabilityFindingDetailOut:
    """Update remediation status (`open`, `patching`, `mitigated`, `accepted_risk`)."""
    return VulnerabilityAssessmentService().update_vulnerability(
        db,
        organization_id=ctx.organization.id,
        actor_id=ctx.user_id,
        vuln_id=vuln_id,
        payload=payload,
        ip_address=request.client.host if request.client else None,
    )


@router.post(
    "/reports/pdf", response_model=VulnerabilityReportPdfOut, status_code=status.HTTP_201_CREATED
)
def generate_vuln_pdf_report_endpoint(
    request: Request,
    ctx: OrgContext = Depends(require_roles("administrator", "soc_analyst")),
    db: Session = Depends(require_db),
    settings: Settings = Depends(get_settings),
) -> VulnerabilityReportPdfOut:
    """Generate a PDF vulnerability assessment report in private storage."""
    return generate_vulnerability_pdf_report(
        db,
        organization_id=ctx.organization.id,
        actor_id=ctx.user_id,
        settings=settings,
        ip_address=request.client.host if request.client else None,
    )


@router.get("/reports/{report_id}/download")
def download_vuln_pdf_report(
    report_id: UUID,
    token: str = Query(..., min_length=8),
    db: Session = Depends(require_db),
    settings: Settings = Depends(get_settings),
) -> Response:
    """Download generated vulnerability PDF report using short-lived expiring HMAC token."""
    report = db.scalar(select(ReportRecord).where(ReportRecord.id == report_id))
    if report is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Vulnerability report not found.",
        )
    if not verify_expiring_download_token(
        settings=settings,
        bucket=report.storage_bucket,
        scoped_path=report.storage_path,
        token=token,
    ):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Invalid or expired signed report download token.",
        )
    payload_bytes = read_private_bytes(
        settings=settings,
        bucket=report.storage_bucket,
        scoped_path=report.storage_path,
    )
    return Response(
        content=payload_bytes,
        media_type="application/pdf",
        headers={
            "Content-Disposition": 'attachment; filename="vulnerability_assessment_report.pdf"',
            "X-Content-Type-Options": "nosniff",
            "Cache-Control": "no-store",
        },
    )
