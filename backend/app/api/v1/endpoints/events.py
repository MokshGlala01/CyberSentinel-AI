"""Centralized SIEM security event ingestion, normalization, search, and export endpoints."""

import math
from datetime import datetime
from typing import Literal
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
from sqlalchemy.orm import Session

from app.adapters.registry import parse_logs_by_format
from app.api.deps import OrgContext, get_org_context, require_roles
from app.core.config import Settings, get_settings
from app.db.session import require_db
from app.repositories.event_repository import SecurityEventRepository
from app.schemas.events import (
    EventIngestRequest,
    EventIngestResponse,
    PaginatedEventsResponse,
    SecurityEventDetailOut,
    SyntheticSeedRequest,
    SyntheticSeedResponse,
)
from app.services.audit_service import record_audit_event
from app.services.event_service import (
    detect_upload_format,
    export_events_csv,
    generate_synthetic_dataset,
    ingest_normalized_events,
    ingest_raw_log_text,
    to_event_detail_out,
    to_normalized_event_out,
    validate_and_decode_upload,
)

router = APIRouter(prefix="/events", tags=["SIEM Security Events"])


@router.get(
    "",
    response_model=PaginatedEventsResponse,
    summary="List normalized security events with filtering and pagination",
)
def list_security_events(
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=25, ge=1, le=100),
    q: str | None = Query(default=None, max_length=200),
    severity: str | None = Query(default=None),
    source: str | None = Query(default=None),
    start_date: datetime | None = Query(default=None),
    end_date: datetime | None = Query(default=None),
    dataset_mode: Literal["live", "imported", "synthetic"] = Query(default="live"),
    ctx: OrgContext = Depends(get_org_context),
    db: Session = Depends(require_db),
) -> PaginatedEventsResponse:
    """Query organization-scoped security events without mixing synthetic and live data."""
    repo = SecurityEventRepository(db)
    rows, total = repo.list_paginated(
        organization_id=ctx.organization.id,
        dataset_mode=dataset_mode,
        page=page,
        page_size=page_size,
        q=q,
        severity=severity,
        source=source,
        start_date=start_date,
        end_date=end_date,
    )
    total_pages = max(1, math.ceil(total / page_size))
    is_realtime = dataset_mode == "live"
    notice = (
        "Live monitoring telemetry stream."
        if is_realtime
        else f"Displaying {dataset_mode} records (not real-time monitoring)."
    )

    return PaginatedEventsResponse(
        items=[to_normalized_event_out(row) for row in rows],
        total=total,
        page=page,
        page_size=page_size,
        total_pages=total_pages,
        dataset_mode=dataset_mode,
        is_realtime_monitoring=is_realtime,
        notice=notice,
    )


@router.get(
    "/export",
    summary="Export filtered security events as CSV",
)
def export_security_events_csv(
    request: Request,
    q: str | None = Query(default=None, max_length=200),
    severity: str | None = Query(default=None),
    source: str | None = Query(default=None),
    start_date: datetime | None = Query(default=None),
    end_date: datetime | None = Query(default=None),
    dataset_mode: Literal["live", "imported", "synthetic"] = Query(default="live"),
    ctx: OrgContext = Depends(get_org_context),
    db: Session = Depends(require_db),
) -> Response:
    """Export filtered organization-scoped SIEM events as a formula-safe CSV file."""
    csv_body = export_events_csv(
        db,
        organization_id=ctx.organization.id,
        dataset_mode=dataset_mode,
        q=q,
        severity=severity,
        source=source,
        start_date=start_date,
        end_date=end_date,
    )
    record_audit_event(
        db,
        organization_id=ctx.organization.id,
        actor_id=ctx.user_id,
        action="EVENTS_CSV_EXPORTED",
        resource_type="security_event",
        ip_address=request.client.host if request.client else None,
        metadata={"dataset_mode": dataset_mode, "severity": severity, "source": source},
    )
    return Response(
        content=csv_body,
        media_type="text/csv; charset=utf-8",
        headers={
            "Content-Disposition": (
                f'attachment; filename="cybersentinel-events-{dataset_mode}.csv"'
            )
        },
    )


@router.get(
    "/{event_id}",
    response_model=SecurityEventDetailOut,
    summary="Get full normalized and raw security event details",
)
def get_security_event_detail(
    event_id: UUID,
    ctx: OrgContext = Depends(get_org_context),
    db: Session = Depends(require_db),
) -> SecurityEventDetailOut:
    """Return full event details strictly scoped to the caller's active organization."""
    repo = SecurityEventRepository(db)
    row = repo.get_by_id(ctx.organization.id, event_id)
    if row is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Security event not found in active organization.",
        )
    return to_event_detail_out(row)


@router.post(
    "/ingest",
    response_model=EventIngestResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Normalize, deduplicate, and ingest raw security log text",
)
def ingest_security_events_text(
    request: Request,
    payload: EventIngestRequest,
    ctx: OrgContext = Depends(require_roles("administrator", "soc_analyst")),
    db: Session = Depends(require_db),
    settings: Settings = Depends(get_settings),
) -> EventIngestResponse:
    """Ingest JSON, CSV, Wazuh, Snort, Windows Event, or Linux auth logs."""
    result = ingest_raw_log_text(
        db,
        organization_id=ctx.organization.id,
        fmt=payload.format,
        raw_content=payload.content,
        ingest_source_type=payload.ingest_source_type,
        max_records=settings.MAX_INGEST_RECORDS,
    )
    record_audit_event(
        db,
        organization_id=ctx.organization.id,
        actor_id=ctx.user_id,
        action="EVENTS_INGESTED",
        resource_type="security_event",
        ip_address=request.client.host if request.client else None,
        metadata={
            "format": payload.format,
            "ingest_source_type": payload.ingest_source_type,
            "inserted_count": result.inserted_count,
            "duplicate_count": result.duplicate_count,
        },
    )
    return result


@router.post(
    "/import",
    response_model=EventIngestResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Securely import a security log file (.json, .csv, .log, .txt, .xml)",
)
async def import_security_events_file(
    request: Request,
    file: UploadFile = File(...),
    format: str | None = Form(default=None),
    ctx: OrgContext = Depends(require_roles("administrator", "soc_analyst")),
    db: Session = Depends(require_db),
    settings: Settings = Depends(get_settings),
) -> EventIngestResponse:
    """Validate, normalize, deduplicate, and store an uploaded log file."""
    filename, decoded = await validate_and_decode_upload(file, settings)
    resolved_fmt = detect_upload_format(filename, decoded, format)
    normalized = parse_logs_by_format(
        resolved_fmt, decoded, max_records=settings.MAX_INGEST_RECORDS
    )
    result = ingest_normalized_events(
        db,
        organization_id=ctx.organization.id,
        fmt=resolved_fmt,
        normalized_events=normalized,
        ingest_source_type="imported",
    )
    record_audit_event(
        db,
        organization_id=ctx.organization.id,
        actor_id=ctx.user_id,
        action="EVENTS_FILE_IMPORTED",
        resource_type="security_event",
        ip_address=request.client.host if request.client else None,
        metadata={
            "filename": filename,
            "format": resolved_fmt,
            "inserted_count": result.inserted_count,
            "duplicate_count": result.duplicate_count,
        },
    )
    return result


@router.post(
    "/synthetic-seed",
    response_model=SyntheticSeedResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Generate an isolated synthetic demo dataset (>= 200 events, RFC 5737 IPs)",
)
def seed_synthetic_security_events(
    request: Request,
    payload: SyntheticSeedRequest = SyntheticSeedRequest(),
    ctx: OrgContext = Depends(require_roles("administrator", "soc_analyst")),
    db: Session = Depends(require_db),
) -> SyntheticSeedResponse:
    """Seed isolated synthetic events without mixing with live monitoring records."""
    result = generate_synthetic_dataset(
        db,
        organization_id=ctx.organization.id,
        count=payload.count,
    )
    record_audit_event(
        db,
        organization_id=ctx.organization.id,
        actor_id=ctx.user_id,
        action="SYNTHETIC_DATASET_SEEDED",
        resource_type="security_event",
        ip_address=request.client.host if request.client else None,
        metadata={
            "generated_count": result.generated_count,
            "inserted_count": result.inserted_count,
        },
    )
    return result
