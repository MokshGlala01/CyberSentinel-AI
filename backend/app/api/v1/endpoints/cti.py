"""REST endpoints for Cyber Threat Intelligence (VirusTotal, AbuseIPDB, NVD, MITRE)."""

from __future__ import annotations

from typing import Any, Dict, List, Literal
from uuid import UUID

from fastapi import APIRouter, Depends, Query, Request, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import OrgContext, get_org_context, require_roles
from app.core.config import Settings, get_settings
from app.db.session import require_db
from app.models.soc import ThreatIndicator, ThreatIntelLookup
from app.schemas.phase9 import (
    CtiLookupRequest,
    CtiLookupResponse,
    CtiProviderResultOut,
    MitreTechniqueOut,
    ThreatIndicatorCreateRequest,
    ThreatIndicatorOut,
    ThreatIndicatorUpdateRequest,
)
from app.services.cti_service import CtiService
from app.services.mitre_catalog import build_mitre_matrix

router = APIRouter(prefix="/cti", tags=["Cyber Threat Intelligence"])


@router.post("/lookup", response_model=CtiLookupResponse)
def lookup_cti_indicator(
    request: Request,
    payload: CtiLookupRequest,
    ctx: OrgContext = Depends(require_roles("administrator", "soc_analyst")),
    db: Session = Depends(require_db),
    settings: Settings = Depends(get_settings),
) -> CtiLookupResponse:
    """Query VirusTotal, AbuseIPDB, NVD, or MITRE ATT&CK cleanly with caching."""
    return CtiService().lookup_indicator(
        db,
        organization_id=ctx.organization.id,
        actor_id=ctx.user_id,
        settings=settings,
        payload=payload,
        ip_address=request.client.host if request.client else None,
    )


@router.get("/history", response_model=List[CtiProviderResultOut])
def list_cti_history(
    dataset_mode: Literal["live", "demo"] = Query(default="live"),
    limit: int = Query(default=40, ge=1, le=200),
    ctx: OrgContext = Depends(get_org_context),
    db: Session = Depends(require_db),
) -> List[CtiProviderResultOut]:
    """List cached CTI lookup history scoped by organization and dataset mode."""
    rows = db.scalars(
        select(ThreatIntelLookup)
        .where(
            ThreatIntelLookup.organization_id == ctx.organization.id,
            ThreatIntelLookup.is_synthetic.is_(dataset_mode == "demo"),
        )
        .order_by(ThreatIntelLookup.created_at.desc())
        .limit(limit)
    ).all()
    return [
        CtiProviderResultOut(
            id=r.id,
            provider=r.provider,  # type: ignore[arg-type]
            indicator_value=r.indicator_value,
            indicator_type=r.indicator_type,  # type: ignore[arg-type]
            status=r.status,  # type: ignore[arg-type]
            risk_score=r.risk_score,
            severity=r.severity,
            source_attribution=r.source_attribution or r.provider,
            mitre_tactic=r.mitre_tactic,
            mitre_technique=r.mitre_technique,
            summary=r.summary or "",
            from_cache=False,
            cached_until=r.cached_until,
            last_updated_at=r.created_at,
            raw_summary=r.raw_summary,
        )
        for r in rows
    ]


@router.get("/iocs", response_model=List[ThreatIndicatorOut])
def list_iocs(
    dataset_mode: Literal["live", "demo"] = Query(default="live"),
    q: str | None = Query(default=None, max_length=200),
    category: str | None = Query(default=None),
    ctx: OrgContext = Depends(get_org_context),
    db: Session = Depends(require_db),
) -> List[ThreatIndicatorOut]:
    """List categorized Threat Indicators (IOCs) isolated by live vs demo dataset mode."""
    stmt = select(ThreatIndicator).where(
        ThreatIndicator.organization_id == ctx.organization.id,
        ThreatIndicator.is_synthetic.is_(dataset_mode == "demo"),
    )
    if category and category != "all":
        stmt = stmt.where(ThreatIndicator.category == category)
    rows = db.scalars(stmt.order_by(ThreatIndicator.last_seen_at.desc()).limit(200)).all()
    if q and q.strip():
        needle = q.strip().lower()
        rows = [
            r
            for r in rows
            if needle in r.indicator_value.lower()
            or needle in (r.threat_actor or "").lower()
            or needle in (r.summary or "").lower()
        ]
    return [
        ThreatIndicatorOut(
            id=r.id,
            organization_id=r.organization_id,
            indicator_value=r.indicator_value,
            indicator_type=r.indicator_type,
            category=r.category,
            confidence=r.confidence,
            threat_actor=r.threat_actor,
            source=r.source,
            mitre_tactic=r.mitre_tactic,
            mitre_technique=r.mitre_technique,
            summary=r.summary,
            enrichment_data=r.enrichment_data,
            is_active=r.is_active,
            is_synthetic=r.is_synthetic,
            last_checked_at=r.last_checked_at,
            first_seen_at=r.first_seen_at,
            last_seen_at=r.last_seen_at,
        )
        for r in rows
    ]


@router.post("/iocs", response_model=ThreatIndicatorOut, status_code=status.HTTP_201_CREATED)
def create_ioc(
    request: Request,
    payload: ThreatIndicatorCreateRequest,
    ctx: OrgContext = Depends(require_roles("administrator", "soc_analyst")),
    db: Session = Depends(require_db),
) -> ThreatIndicatorOut:
    """Register or categorize an organization Threat Indicator (Admin / Analyst)."""
    return CtiService().create_ioc(
        db,
        organization_id=ctx.organization.id,
        actor_id=ctx.user_id,
        payload=payload,
        ip_address=request.client.host if request.client else None,
    )


@router.patch("/iocs/{ioc_id}", response_model=ThreatIndicatorOut)
def update_ioc(
    ioc_id: UUID,
    request: Request,
    payload: ThreatIndicatorUpdateRequest,
    ctx: OrgContext = Depends(require_roles("administrator", "soc_analyst")),
    db: Session = Depends(require_db),
) -> ThreatIndicatorOut:
    """Update IOC status, confidence, categorization, or ATT&CK mapping."""
    return CtiService().update_ioc(
        db,
        organization_id=ctx.organization.id,
        actor_id=ctx.user_id,
        ioc_id=ioc_id,
        payload=payload,
        ip_address=request.client.host if request.client else None,
    )


@router.get("/cves")
def search_cves(
    q: str = Query(..., min_length=3, max_length=120),
    ctx: OrgContext = Depends(get_org_context),
    settings: Settings = Depends(get_settings),
) -> Dict[str, Any]:
    """Search NIST NVD CVE v2.0 database without fabricating unavailable results."""
    _ = ctx
    return CtiService().search_nvd_cves(q, settings)


@router.get("/mitre", response_model=List[MitreTechniqueOut])
def get_mitre_attack_matrix(
    dataset_mode: Literal["live", "demo"] = Query(default="live"),
    ctx: OrgContext = Depends(get_org_context),
    db: Session = Depends(require_db),
) -> List[MitreTechniqueOut]:
    """Return MITRE ATT&CK matrix enriched with org event and IOC matches."""
    return build_mitre_matrix(
        db,
        organization_id=ctx.organization.id,
        is_synthetic=(dataset_mode == "demo"),
    )
