"""Organization-isolated SOC endpoints protected by server-side RBAC."""

from typing import List
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import OrgContext, get_org_context, require_roles
from app.db.session import require_db
from app.models.soc import Alert, Asset, AuditLog, Incident, IntegrationSetting
from app.schemas.soc import (
    AlertOut,
    AlertUpdateRequest,
    AssetCreateRequest,
    AssetOut,
    AuditLogOut,
    IncidentCreateRequest,
    IncidentOut,
    IncidentUpdateRequest,
    IntegrationOut,
    IntegrationUpdateRequest,
)
from app.services.audit_service import record_audit_event

router = APIRouter(tags=["SOC Operations"])


@router.get("/assets", response_model=List[AssetOut])
def list_assets(
    ctx: OrgContext = Depends(get_org_context),
    db: Session = Depends(require_db),
) -> List[AssetOut]:
    """Read monitored assets for the caller's active organization."""
    rows = db.scalars(
        select(Asset)
        .where(Asset.organization_id == ctx.organization.id)
        .order_by(Asset.created_at.desc())
    ).all()
    return [
        AssetOut(
            id=row.id,
            organization_id=row.organization_id,
            hostname=row.hostname,
            ip_address=str(row.ip_address),
            os_family=row.os_family,
            asset_type=row.asset_type,
            criticality=row.criticality,
            status=row.status,
            created_at=row.created_at,
        )
        for row in rows
    ]


@router.post("/assets", response_model=AssetOut, status_code=status.HTTP_201_CREATED)
def create_asset(
    request: Request,
    payload: AssetCreateRequest,
    ctx: OrgContext = Depends(require_roles("administrator")),
    db: Session = Depends(require_db),
) -> AssetOut:
    """Register a monitored asset (Administrator only)."""
    asset = Asset(
        organization_id=ctx.organization.id,
        hostname=payload.hostname.strip(),
        ip_address=payload.ip_address.strip(),
        os_family=payload.os_family,
        asset_type=payload.asset_type,
        criticality=payload.criticality,
    )
    db.add(asset)
    db.commit()
    db.refresh(asset)

    record_audit_event(
        db,
        organization_id=ctx.organization.id,
        actor_id=ctx.user_id,
        action="ASSET_CREATED",
        resource_type="asset",
        resource_id=asset.id,
        ip_address=request.client.host if request.client else None,
        metadata={"hostname": asset.hostname},
    )

    return AssetOut(
        id=asset.id,
        organization_id=asset.organization_id,
        hostname=asset.hostname,
        ip_address=str(asset.ip_address),
        os_family=asset.os_family,
        asset_type=asset.asset_type,
        criticality=asset.criticality,
        status=asset.status,
        created_at=asset.created_at,
    )


@router.get("/alerts", response_model=List[AlertOut])
def list_alerts(
    ctx: OrgContext = Depends(get_org_context),
    db: Session = Depends(require_db),
) -> List[AlertOut]:
    """Read alerts scoped strictly to the caller's active organization."""
    rows = db.scalars(
        select(Alert)
        .where(Alert.organization_id == ctx.organization.id)
        .order_by(Alert.detected_at.desc())
    ).all()
    return [
        AlertOut(
            id=row.id,
            organization_id=row.organization_id,
            source=row.source,
            title=row.title,
            description=row.description,
            severity=row.severity,
            status=row.status,
            ml_anomaly_score=row.ml_anomaly_score,
            detected_at=row.detected_at,
        )
        for row in rows
    ]


@router.patch("/alerts/{alert_id}", response_model=AlertOut)
def update_alert_status(
    alert_id: UUID,
    request: Request,
    payload: AlertUpdateRequest,
    ctx: OrgContext = Depends(require_roles("administrator", "soc_analyst")),
    db: Session = Depends(require_db),
) -> AlertOut:
    """Triage an alert inside the caller's organization (SOC Analyst / Admin)."""
    alert = db.scalar(
        select(Alert).where(
            Alert.id == alert_id,
            Alert.organization_id == ctx.organization.id,
        )
    )
    if alert is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Alert not found in active organization.",
        )

    alert.status = payload.status
    db.add(alert)
    db.commit()
    db.refresh(alert)

    record_audit_event(
        db,
        organization_id=ctx.organization.id,
        actor_id=ctx.user_id,
        action="ALERT_TRIAGED",
        resource_type="alert",
        resource_id=alert.id,
        ip_address=request.client.host if request.client else None,
        metadata={"status": alert.status},
    )

    return AlertOut(
        id=alert.id,
        organization_id=alert.organization_id,
        source=alert.source,
        title=alert.title,
        description=alert.description,
        severity=alert.severity,
        status=alert.status,
        ml_anomaly_score=alert.ml_anomaly_score,
        detected_at=alert.detected_at,
    )


@router.get("/incidents", response_model=List[IncidentOut])
def list_incidents(
    ctx: OrgContext = Depends(get_org_context),
    db: Session = Depends(require_db),
) -> List[IncidentOut]:
    """Read incident cases scoped strictly to the caller's organization."""
    rows = db.scalars(
        select(Incident)
        .where(Incident.organization_id == ctx.organization.id)
        .order_by(Incident.updated_at.desc())
    ).all()
    return [
        IncidentOut(
            id=row.id,
            organization_id=row.organization_id,
            case_number=row.case_number,
            title=row.title,
            summary=row.summary,
            severity=row.severity,
            status=row.status,
            created_at=row.created_at,
            updated_at=row.updated_at,
        )
        for row in rows
    ]


@router.post("/incidents", response_model=IncidentOut, status_code=status.HTTP_201_CREATED)
def create_incident(
    request: Request,
    payload: IncidentCreateRequest,
    ctx: OrgContext = Depends(require_roles("administrator", "soc_analyst")),
    db: Session = Depends(require_db),
) -> IncidentOut:
    """Create an incident case inside the active organization (SOC Analyst / Admin)."""
    incident = Incident(
        organization_id=ctx.organization.id,
        case_number=payload.case_number.strip(),
        title=payload.title.strip(),
        summary=payload.summary,
        severity=payload.severity,
        created_by=ctx.user_id,
    )
    db.add(incident)
    db.commit()
    db.refresh(incident)

    record_audit_event(
        db,
        organization_id=ctx.organization.id,
        actor_id=ctx.user_id,
        action="INCIDENT_CREATED",
        resource_type="incident",
        resource_id=incident.id,
        ip_address=request.client.host if request.client else None,
        metadata={"case_number": incident.case_number},
    )

    return IncidentOut(
        id=incident.id,
        organization_id=incident.organization_id,
        case_number=incident.case_number,
        title=incident.title,
        summary=incident.summary,
        severity=incident.severity,
        status=incident.status,
        created_at=incident.created_at,
        updated_at=incident.updated_at,
    )


@router.patch("/incidents/{incident_id}", response_model=IncidentOut)
def update_incident(
    incident_id: UUID,
    request: Request,
    payload: IncidentUpdateRequest,
    ctx: OrgContext = Depends(require_roles("administrator", "soc_analyst")),
    db: Session = Depends(require_db),
) -> IncidentOut:
    """Update incident status within the active organization."""
    incident = db.scalar(
        select(Incident).where(
            Incident.id == incident_id,
            Incident.organization_id == ctx.organization.id,
        )
    )
    if incident is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Incident not found in active organization.",
        )

    incident.status = payload.status
    if payload.summary is not None:
        incident.summary = payload.summary
    db.add(incident)
    db.commit()
    db.refresh(incident)

    record_audit_event(
        db,
        organization_id=ctx.organization.id,
        actor_id=ctx.user_id,
        action="INCIDENT_UPDATED",
        resource_type="incident",
        resource_id=incident.id,
        ip_address=request.client.host if request.client else None,
        metadata={"status": incident.status},
    )

    return IncidentOut(
        id=incident.id,
        organization_id=incident.organization_id,
        case_number=incident.case_number,
        title=incident.title,
        summary=incident.summary,
        severity=incident.severity,
        status=incident.status,
        created_at=incident.created_at,
        updated_at=incident.updated_at,
    )


@router.get("/integrations", response_model=List[IntegrationOut])
def list_integrations(
    ctx: OrgContext = Depends(get_org_context),
    db: Session = Depends(require_db),
) -> List[IntegrationOut]:
    """List integration settings for the active organization."""
    rows = db.scalars(
        select(IntegrationSetting)
        .where(IntegrationSetting.organization_id == ctx.organization.id)
        .order_by(IntegrationSetting.provider.asc())
    ).all()
    return [
        IntegrationOut(
            id=row.id,
            organization_id=row.organization_id,
            provider=row.provider,
            endpoint_url=row.endpoint_url,
            is_enabled=row.is_enabled,
            config=row.config,
            updated_at=row.updated_at,
        )
        for row in rows
    ]


@router.put("/integrations/{provider}", response_model=IntegrationOut)
def upsert_integration(
    provider: str,
    request: Request,
    payload: IntegrationUpdateRequest,
    ctx: OrgContext = Depends(require_roles("administrator")),
    db: Session = Depends(require_db),
) -> IntegrationOut:
    """Configure an integration connector (Administrator only)."""
    allowed_providers = {"wazuh", "snort", "nmap", "owasp_zap", "n8n", "slack"}
    if provider not in allowed_providers:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Unsupported integration provider.",
        )

    existing = db.scalar(
        select(IntegrationSetting).where(
            IntegrationSetting.organization_id == ctx.organization.id,
            IntegrationSetting.provider == provider,
        )
    )
    if existing is None:
        existing = IntegrationSetting(
            organization_id=ctx.organization.id,
            provider=provider,
        )

    existing.endpoint_url = payload.endpoint_url
    existing.is_enabled = payload.is_enabled
    existing.config = payload.config
    existing.updated_by = ctx.user_id

    db.add(existing)
    db.commit()
    db.refresh(existing)

    record_audit_event(
        db,
        organization_id=ctx.organization.id,
        actor_id=ctx.user_id,
        action="INTEGRATION_UPDATED",
        resource_type="integration_setting",
        resource_id=existing.id,
        ip_address=request.client.host if request.client else None,
        metadata={"provider": provider, "is_enabled": existing.is_enabled},
    )

    return IntegrationOut(
        id=existing.id,
        organization_id=existing.organization_id,
        provider=existing.provider,
        endpoint_url=existing.endpoint_url,
        is_enabled=existing.is_enabled,
        config=existing.config,
        updated_at=existing.updated_at,
    )


@router.get("/audit-logs", response_model=List[AuditLogOut])
def list_audit_logs(
    ctx: OrgContext = Depends(require_roles("administrator", "soc_analyst")),
    db: Session = Depends(require_db),
) -> List[AuditLogOut]:
    """Read immutable audit logs for the caller's active organization (Admin / Analyst)."""
    rows = db.scalars(
        select(AuditLog)
        .where(AuditLog.organization_id == ctx.organization.id)
        .order_by(AuditLog.created_at.desc())
        .limit(100)
    ).all()
    return [
        AuditLogOut(
            id=row.id,
            organization_id=row.organization_id,
            actor_id=row.actor_id,
            action=row.action,
            resource_type=row.resource_type,
            resource_id=row.resource_id,
            outcome=row.outcome,
            metadata=row.metadata_json,
            created_at=row.created_at,
        )
        for row in rows
    ]
