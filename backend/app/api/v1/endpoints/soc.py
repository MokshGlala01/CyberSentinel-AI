"""Organization-isolated SOC endpoints protected by server-side RBAC."""

from typing import List
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import OrgContext, get_org_context, require_roles
from app.db.session import require_db
from app.models.soc import Agent, Alert, Asset, AuditLog, Incident, IntegrationSetting
from app.repositories.soc_repository import SocRepository
from app.schemas.soc import (
    AgentCreateRequest,
    AgentOut,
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
    NotificationOut,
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


@router.get("/agents", response_model=List[AgentOut])
def list_agents(
    ctx: OrgContext = Depends(get_org_context),
    db: Session = Depends(require_db),
) -> List[AgentOut]:
    """List Wazuh/Snort/custom sensor agents for the active organization."""
    rows = SocRepository(db).list_agents(ctx.organization.id)
    return [
        AgentOut(
            id=row.id,
            organization_id=row.organization_id,
            asset_id=row.asset_id,
            agent_name=row.agent_name,
            agent_type=row.agent_type,
            external_agent_id=row.external_agent_id,
            version=row.version,
            status=row.status,
            last_heartbeat_at=row.last_heartbeat_at,
            created_at=row.created_at,
        )
        for row in rows
    ]


@router.post("/agents", response_model=AgentOut, status_code=status.HTTP_201_CREATED)
def register_agent(
    request: Request,
    payload: AgentCreateRequest,
    ctx: OrgContext = Depends(require_roles("administrator")),
    db: Session = Depends(require_db),
) -> AgentOut:
    """Register a security sensor agent inside the active organization (Admin only)."""
    repo = SocRepository(db)
    existing = repo.get_agent_by_external_id(
        ctx.organization.id, payload.external_agent_id.strip()
    )
    if existing is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Agent external_agent_id already registered in organization.",
        )

    agent = Agent(
        organization_id=ctx.organization.id,
        asset_id=payload.asset_id,
        agent_name=payload.agent_name.strip(),
        agent_type=payload.agent_type,
        external_agent_id=payload.external_agent_id.strip(),
        version=payload.version,
        status=payload.status,
    )
    db.add(agent)
    db.commit()
    db.refresh(agent)

    record_audit_event(
        db,
        organization_id=ctx.organization.id,
        actor_id=ctx.user_id,
        action="AGENT_REGISTERED",
        resource_type="agent",
        resource_id=agent.id,
        ip_address=request.client.host if request.client else None,
        metadata={"agent_name": agent.agent_name, "agent_type": agent.agent_type},
    )

    return AgentOut(
        id=agent.id,
        organization_id=agent.organization_id,
        asset_id=agent.asset_id,
        agent_name=agent.agent_name,
        agent_type=agent.agent_type,
        external_agent_id=agent.external_agent_id,
        version=agent.version,
        status=agent.status,
        last_heartbeat_at=agent.last_heartbeat_at,
        created_at=agent.created_at,
    )


@router.get("/notifications", response_model=List[NotificationOut])
def list_notifications(
    ctx: OrgContext = Depends(get_org_context),
    db: Session = Depends(require_db),
) -> List[NotificationOut]:
    """Read notifications scoped to the caller's organization and profile."""
    rows = SocRepository(db).list_notifications(ctx.organization.id, ctx.user_id)
    return [
        NotificationOut(
            id=row.id,
            organization_id=row.organization_id,
            recipient_id=row.recipient_id,
            title=row.title,
            message=row.message,
            severity=row.severity,
            link_path=row.link_path,
            is_read=row.is_read,
            read_at=row.read_at,
            created_at=row.created_at,
        )
        for row in rows
    ]


@router.patch("/notifications/{notification_id}/read", response_model=NotificationOut)
def mark_notification_as_read(
    notification_id: UUID,
    ctx: OrgContext = Depends(get_org_context),
    db: Session = Depends(require_db),
) -> NotificationOut:
    """Mark an organization notification as read for the authenticated caller."""
    updated = SocRepository(db).mark_notification_read(
        ctx.organization.id, ctx.user_id, notification_id
    )
    if updated is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Notification not found in active organization.",
        )
    return NotificationOut(
        id=updated.id,
        organization_id=updated.organization_id,
        recipient_id=updated.recipient_id,
        title=updated.title,
        message=updated.message,
        severity=updated.severity,
        link_path=updated.link_path,
        is_read=updated.is_read,
        read_at=updated.read_at,
        created_at=updated.created_at,
    )
