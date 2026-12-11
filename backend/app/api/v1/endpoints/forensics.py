"""Digital forensics case management, secure evidence vault, custody, and PDF report API."""

from typing import List
from uuid import UUID

from fastapi import (
    APIRouter,
    Depends,
    File,
    Form,
    HTTPException,
    Query,
    Request,
    Response,
    UploadFile,
    status,
)
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import OrgContext, get_org_context, require_roles
from app.core.config import Settings, get_settings
from app.db.session import require_db
from app.models.soc import EvidenceFile
from app.schemas.forensics import (
    ChainOfCustodyEntryOut,
    CustodyTransferRequest,
    EvidenceDetailOut,
    EvidenceFileOut,
    EvidenceSignedUrlOut,
    EvidenceVerificationResultOut,
    ForensicCaseCreateRequest,
    ForensicCaseDetailOut,
    ForensicCaseOut,
    ForensicCaseUpdateRequest,
    ForensicNoteCreateRequest,
    ForensicNoteOut,
    ReconstructedTimelineEventOut,
    ReportRecordOut,
)
from app.services.evidence_storage import read_private_bytes, verify_expiring_download_token
from app.services.forensic_report_service import (
    download_forensic_report_bytes,
    generate_forensic_pdf_report,
)
from app.services.forensic_service import (
    _log_evidence_access,
    add_forensic_note,
    append_custody_transfer,
    create_forensic_case,
    get_evidence_detail,
    get_forensic_case_detail,
    issue_signed_evidence_url,
    list_evidence_files,
    list_forensic_cases,
    reconstruct_case_timeline,
    update_forensic_case,
    upload_forensic_evidence,
    verify_evidence_integrity,
)

router = APIRouter(tags=["Digital Forensics & Evidence Vault"])


# ---------------------------------------------------------------------------
# Forensic Investigation Cases
# ---------------------------------------------------------------------------


@router.get("/forensics/cases", response_model=List[ForensicCaseOut])
def list_cases(
    ctx: OrgContext = Depends(get_org_context),
    db: Session = Depends(require_db),
) -> List[ForensicCaseOut]:
    """List organization forensic investigation cases."""
    return list_forensic_cases(db, ctx.organization.id)


@router.post(
    "/forensics/cases",
    response_model=ForensicCaseOut,
    status_code=status.HTTP_201_CREATED,
)
def create_case(
    request: Request,
    payload: ForensicCaseCreateRequest,
    ctx: OrgContext = Depends(require_roles("administrator", "soc_analyst")),
    db: Session = Depends(require_db),
) -> ForensicCaseOut:
    """Create a forensic case associated with a security incident."""
    return create_forensic_case(
        db,
        organization_id=ctx.organization.id,
        actor_id=ctx.user_id,
        payload=payload,
        ip_address=request.client.host if request.client else None,
    )


@router.get("/forensics/cases/{case_id}", response_model=ForensicCaseDetailOut)
def get_case(
    case_id: UUID,
    ctx: OrgContext = Depends(get_org_context),
    db: Session = Depends(require_db),
) -> ForensicCaseDetailOut:
    """Inspect a forensic investigation case including evidence, timeline, and reports."""
    return get_forensic_case_detail(
        db,
        organization_id=ctx.organization.id,
        case_id=case_id,
    )


@router.patch("/forensics/cases/{case_id}", response_model=ForensicCaseOut)
def patch_case(
    case_id: UUID,
    request: Request,
    payload: ForensicCaseUpdateRequest,
    ctx: OrgContext = Depends(require_roles("administrator", "soc_analyst")),
    db: Session = Depends(require_db),
) -> ForensicCaseOut:
    """Update forensic findings, examiner assignment, status, or recommendations."""
    return update_forensic_case(
        db,
        organization_id=ctx.organization.id,
        case_id=case_id,
        actor_id=ctx.user_id,
        payload=payload,
        ip_address=request.client.host if request.client else None,
    )


@router.post(
    "/forensics/cases/{case_id}/notes",
    response_model=ForensicNoteOut,
    status_code=status.HTTP_201_CREATED,
)
def add_case_note(
    case_id: UUID,
    request: Request,
    payload: ForensicNoteCreateRequest,
    ctx: OrgContext = Depends(require_roles("administrator", "soc_analyst")),
    db: Session = Depends(require_db),
) -> ForensicNoteOut:
    """Record a forensic investigation note."""
    return add_forensic_note(
        db,
        organization_id=ctx.organization.id,
        case_id=case_id,
        actor_id=ctx.user_id,
        payload=payload,
        ip_address=request.client.host if request.client else None,
    )


@router.post(
    "/forensics/cases/{case_id}/reconstruct-timeline",
    response_model=List[ReconstructedTimelineEventOut],
)
def rebuild_case_timeline(
    case_id: UUID,
    ctx: OrgContext = Depends(require_roles("administrator", "soc_analyst")),
    db: Session = Depends(require_db),
) -> List[ReconstructedTimelineEventOut]:
    """Reconstruct chronological timeline from incident, alert, SIEM, and evidence timestamps."""
    return reconstruct_case_timeline(
        db,
        organization_id=ctx.organization.id,
        case_id=case_id,
        actor_id=ctx.user_id,
    )


@router.post(
    "/forensics/cases/{case_id}/report",
    response_model=ReportRecordOut,
    status_code=status.HTTP_201_CREATED,
)
def generate_case_report(
    case_id: UUID,
    request: Request,
    ctx: OrgContext = Depends(require_roles("administrator", "soc_analyst")),
    db: Session = Depends(require_db),
    settings: Settings = Depends(get_settings),
) -> ReportRecordOut:
    """Generate and archive a ReportLab PDF forensic investigation report."""
    return generate_forensic_pdf_report(
        db,
        settings=settings,
        organization_id=ctx.organization.id,
        case_id=case_id,
        actor_id=ctx.user_id,
        ip_address=request.client.host if request.client else None,
    )


@router.get("/forensics/reports/{report_id}/download")
def download_forensic_report(
    report_id: UUID,
    ctx: OrgContext = Depends(get_org_context),
    db: Session = Depends(require_db),
    settings: Settings = Depends(get_settings),
) -> Response:
    """Download a generated forensic investigation PDF report."""
    report, pdf_bytes = download_forensic_report_bytes(
        db,
        settings=settings,
        organization_id=ctx.organization.id,
        report_id=report_id,
    )
    safe_name = f"cybersentinel-forensic-report-{str(report.id)[:8]}.pdf"
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={
            "Content-Disposition": f'attachment; filename="{safe_name}"',
            "X-Content-Type-Options": "nosniff",
        },
    )


# ---------------------------------------------------------------------------
# Evidence Vault, SHA-256 Verification & Chain of Custody
# ---------------------------------------------------------------------------


@router.get("/evidence", response_model=List[EvidenceFileOut])
def list_evidence(
    case_id: UUID | None = Query(default=None),
    incident_id: UUID | None = Query(default=None),
    category: str | None = Query(default=None),
    integrity_status: str | None = Query(default=None),
    q: str | None = Query(default=None, max_length=200),
    ctx: OrgContext = Depends(get_org_context),
    db: Session = Depends(require_db),
) -> List[EvidenceFileOut]:
    """List forensic evidence artifacts scoped to the active organization."""
    return list_evidence_files(
        db,
        organization_id=ctx.organization.id,
        case_id=case_id,
        incident_id=incident_id,
        category=category,
        integrity_status=integrity_status,
        q=q,
    )


@router.post(
    "/evidence/upload",
    response_model=EvidenceFileOut,
    status_code=status.HTTP_201_CREATED,
)
async def upload_evidence(
    request: Request,
    file: UploadFile = File(...),
    case_id: UUID | None = Form(default=None),
    incident_id: UUID | None = Form(default=None),
    artifact_type: str | None = Form(default=None),
    category: str | None = Form(default=None),
    notes: str | None = Form(default=None),
    ctx: OrgContext = Depends(require_roles("administrator", "soc_analyst")),
    db: Session = Depends(require_db),
    settings: Settings = Depends(get_settings),
) -> EvidenceFileOut:
    """Validate, hash (SHA-256), store privately, and log chain of custody for evidence."""
    return await upload_forensic_evidence(
        db,
        settings=settings,
        organization_id=ctx.organization.id,
        actor_id=ctx.user_id,
        file=file,
        case_id=case_id,
        incident_id=incident_id,
        artifact_type=artifact_type,
        category=category,
        notes=notes,
        ip_address=request.client.host if request.client else None,
    )


@router.post(
    "/forensics/cases/{case_id}/evidence",
    response_model=EvidenceFileOut,
    status_code=status.HTTP_201_CREATED,
)
async def upload_case_evidence(
    case_id: UUID,
    request: Request,
    file: UploadFile = File(...),
    artifact_type: str | None = Form(default=None),
    category: str | None = Form(default=None),
    notes: str | None = Form(default=None),
    ctx: OrgContext = Depends(require_roles("administrator", "soc_analyst")),
    db: Session = Depends(require_db),
    settings: Settings = Depends(get_settings),
) -> EvidenceFileOut:
    """Upload permitted evidence directly into a forensic investigation case."""
    return await upload_forensic_evidence(
        db,
        settings=settings,
        organization_id=ctx.organization.id,
        actor_id=ctx.user_id,
        file=file,
        case_id=case_id,
        artifact_type=artifact_type,
        category=category,
        notes=notes,
        ip_address=request.client.host if request.client else None,
    )


@router.get("/evidence/{evidence_id}", response_model=EvidenceDetailOut)
def get_evidence(
    evidence_id: UUID,
    request: Request,
    ctx: OrgContext = Depends(get_org_context),
    db: Session = Depends(require_db),
) -> EvidenceDetailOut:
    """Inspect evidence details, extracted metadata, custody chain, and access history."""
    return get_evidence_detail(
        db,
        organization_id=ctx.organization.id,
        evidence_id=evidence_id,
        actor_id=ctx.user_id,
        ip_address=request.client.host if request.client else None,
    )


@router.post("/evidence/{evidence_id}/verify", response_model=EvidenceVerificationResultOut)
def verify_evidence(
    evidence_id: UUID,
    request: Request,
    ctx: OrgContext = Depends(require_roles("administrator", "soc_analyst")),
    db: Session = Depends(require_db),
    settings: Settings = Depends(get_settings),
) -> EvidenceVerificationResultOut:
    """Recompute stored evidence SHA-256 digest and validate full chain of custody."""
    return verify_evidence_integrity(
        db,
        settings=settings,
        organization_id=ctx.organization.id,
        evidence_id=evidence_id,
        actor_id=ctx.user_id,
        ip_address=request.client.host if request.client else None,
    )


@router.post(
    "/evidence/{evidence_id}/custody",
    response_model=ChainOfCustodyEntryOut,
    status_code=status.HTTP_201_CREATED,
)
def append_custody(
    evidence_id: UUID,
    request: Request,
    payload: CustodyTransferRequest,
    ctx: OrgContext = Depends(require_roles("administrator", "soc_analyst")),
    db: Session = Depends(require_db),
) -> ChainOfCustodyEntryOut:
    """Append a deterministic hash-chained custody record to an evidence file."""
    return append_custody_transfer(
        db,
        organization_id=ctx.organization.id,
        evidence_id=evidence_id,
        actor_id=ctx.user_id,
        payload=payload,
        ip_address=request.client.host if request.client else None,
    )


@router.post("/evidence/{evidence_id}/signed-url", response_model=EvidenceSignedUrlOut)
def get_signed_evidence_url(
    evidence_id: UUID,
    request: Request,
    ctx: OrgContext = Depends(get_org_context),
    db: Session = Depends(require_db),
    settings: Settings = Depends(get_settings),
) -> EvidenceSignedUrlOut:
    """Issue a short-lived signed download URL and record access & custody events."""
    return issue_signed_evidence_url(
        db,
        settings=settings,
        organization_id=ctx.organization.id,
        evidence_id=evidence_id,
        actor_id=ctx.user_id,
        ip_address=request.client.host if request.client else None,
    )


@router.get("/evidence/{evidence_id}/download")
def download_evidence(
    evidence_id: UUID,
    request: Request,
    token: str | None = Query(default=None),
    ctx: OrgContext = Depends(get_org_context),
    db: Session = Depends(require_db),
    settings: Settings = Depends(get_settings),
) -> Response:
    """Download private evidence safely (never inline/executed) with access logging."""
    ev = db.scalar(
        select(EvidenceFile).where(
            EvidenceFile.id == evidence_id,
            EvidenceFile.organization_id == ctx.organization.id,
        )
    )
    if ev is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Evidence file not found in active organization.",
        )

    if token is not None and not verify_expiring_download_token(
        settings=settings,
        bucket=ev.storage_bucket,
        scoped_path=ev.storage_path,
        token=token,
    ):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Signed download token is invalid or expired.",
        )

    data = read_private_bytes(
        settings=settings,
        bucket=ev.storage_bucket,
        scoped_path=ev.storage_path,
    )
    _log_evidence_access(
        db,
        organization_id=ctx.organization.id,
        evidence_id=ev.id,
        actor_id=ctx.user_id,
        access_type="downloaded",
        ip_address=request.client.host if request.client else None,
        details={"signed_token_used": token is not None},
    )
    db.commit()

    safe_filename = ev.original_filename or ev.file_name
    return Response(
        content=data,
        media_type="application/octet-stream",
        headers={
            "Content-Disposition": f'attachment; filename="{safe_filename}"',
            "X-Content-Type-Options": "nosniff",
        },
    )
