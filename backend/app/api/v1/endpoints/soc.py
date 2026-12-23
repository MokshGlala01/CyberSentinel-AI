"""Organization-isolated SOC endpoints protected by server-side RBAC."""

import ipaddress
from datetime import datetime, timezone
from typing import List
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy import func, or_, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.api.deps import OrgContext, get_org_context, require_roles
from app.db.session import require_db
from app.models.organization import Profile
from app.models.soc import (
    Agent,
    Alert,
    Asset,
    AuditLog,
    CorrelationRule,
    Incident,
    IncidentAlert,
    IntegrationSetting,
    SecurityEvent,
)
from app.repositories.soc_repository import SocRepository
from app.schemas.soc import (
    AgentCreateRequest,
    AgentOut,
    AlertDetailOut,
    AlertEscalateRequest,
    AlertLinkedEventSummary,
    AlertLinkedIncidentSummary,
    AlertOut,
    AlertUpdateRequest,
    AssetCreateRequest,
    AssetOut,
    AuditLogOut,
    ContainmentApprovalRequest,
    IncidentAlertLinkRequest,
    IncidentCreateRequest,
    IncidentDetailOut,
    IncidentEvidenceCreateRequest,
    IncidentMetricsOut,
    IncidentOut,
    IncidentUpdateRequest,
    IntegrationOut,
    IntegrationUpdateRequest,
    InvestigationNoteCreateRequest,
    InvestigationNoteOut,
    NotificationOut,
    PlaybookExecuteRequest,
    PlaybookExecutionOut,
)
from app.services.audit_service import record_audit_event
from app.services.incident_service import (
    add_evidence_reference,
    add_investigation_note,
    create_incident_case,
    get_incident_detail,
    get_incident_metrics,
    link_alerts_to_incident,
    to_alert_out,
    to_incident_out,
    update_incident_case,
    validate_org_assignee,
)
from app.services.playbook_service import (
    approve_containment_execution,
    execute_playbook_for_incident,
)
from app.services.vuln_service import (
    _is_allowlisted_host_or_ip,
    validate_lab_target_url,
)

router = APIRouter(tags=["SOC Operations"])


@router.get("/assets", response_model=List[AssetOut])
def list_assets(
    is_synthetic: bool | None = Query(default=None),
    ctx: OrgContext = Depends(get_org_context),
    db: Session = Depends(require_db),
) -> List[AssetOut]:
    """Read monitored assets for the caller's active organization."""
    stmt = select(Asset).where(Asset.organization_id == ctx.organization.id)
    if is_synthetic is not None:
        stmt = stmt.where(Asset.is_synthetic.is_(is_synthetic))
    rows = db.scalars(stmt.order_by(Asset.created_at.desc())).all()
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
            ownership_confirmed=row.ownership_confirmed,
            authorization_confirmed=row.authorization_confirmed,
            authorized_at=row.authorized_at,
            target_url=row.target_url,
            authorization_notes=row.authorization_notes,
            is_synthetic=row.is_synthetic,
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
    clean_hostname = payload.hostname.strip()
    clean_ip = payload.ip_address.strip()
    try:
        ipaddress.ip_address(clean_ip)
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=(
                f"Invalid IP address '{clean_ip}'. Enter a valid IPv4 or IPv6 address "
                "(e.g., 192.168.56.20)."
            ),
        ) from exc

    validated_url = validate_lab_target_url(payload.target_url)

    if payload.authorization_confirmed and not _is_allowlisted_host_or_ip(clean_ip):
        if not _is_allowlisted_host_or_ip(clean_hostname):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=(
                    f"Asset IP '{clean_ip}' is outside private/lab allowlists "
                    "(10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, loopback)."
                ),
            )

    is_authorized = bool(payload.ownership_confirmed and payload.authorization_confirmed)
    asset = Asset(
        organization_id=ctx.organization.id,
        hostname=clean_hostname,
        ip_address=clean_ip,
        os_family=payload.os_family.strip() if payload.os_family else None,
        asset_type=payload.asset_type,
        criticality=payload.criticality,
        target_url=validated_url,
        ownership_confirmed=payload.ownership_confirmed,
        authorization_confirmed=payload.authorization_confirmed,
        authorization_notes=payload.authorization_notes.strip()
        if payload.authorization_notes
        else None,
        authorized_by=ctx.user_id if is_authorized else None,
        authorized_at=datetime.now(timezone.utc) if is_authorized else None,
    )
    db.add(asset)
    try:
        db.commit()
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=(
                f"An asset with hostname '{clean_hostname}' already exists in this "
                "organization."
            ),
        ) from exc
    db.refresh(asset)

    record_audit_event(
        db,
        organization_id=ctx.organization.id,
        actor_id=ctx.user_id,
        action="ASSET_CREATED",
        resource_type="asset",
        resource_id=asset.id,
        ip_address=request.client.host if request.client else None,
        metadata={
            "hostname": asset.hostname,
            "ownership_confirmed": asset.ownership_confirmed,
            "authorization_confirmed": asset.authorization_confirmed,
        },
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
        ownership_confirmed=asset.ownership_confirmed,
        authorization_confirmed=asset.authorization_confirmed,
        authorized_at=asset.authorized_at,
        target_url=asset.target_url,
        authorization_notes=asset.authorization_notes,
        created_at=asset.created_at,
    )


@router.get("/alerts", response_model=List[AlertOut])
def list_alerts(
    q: str | None = Query(default=None, max_length=200),
    severity: str | None = Query(default=None),
    alert_status: str | None = Query(default=None, alias="status"),
    category: str | None = Query(default=None),
    source: str | None = Query(default=None),
    is_synthetic: bool | None = Query(default=None),
    ctx: OrgContext = Depends(get_org_context),
    db: Session = Depends(require_db),
) -> List[AlertOut]:
    """Read searchable/filterable alerts scoped strictly to the active organization."""
    stmt = select(Alert).where(Alert.organization_id == ctx.organization.id)
    if severity and severity != "all":
        stmt = stmt.where(Alert.severity == severity.lower())
    if alert_status and alert_status != "all":
        stmt = stmt.where(Alert.status == alert_status.lower())
    if category and category != "all":
        stmt = stmt.where(Alert.alert_category == category)
    if source and source != "all":
        stmt = stmt.where(Alert.source == source)
    if is_synthetic is not None:
        stmt = stmt.where(Alert.is_synthetic.is_(is_synthetic))
    if q and q.strip():
        pattern = f"%{q.strip()}%"
        stmt = stmt.where(
            or_(
                Alert.title.ilike(pattern),
                Alert.description.ilike(pattern),
                Alert.alert_category.ilike(pattern),
                Alert.source.ilike(pattern),
            )
        )

    rows = list(db.scalars(stmt.order_by(Alert.detected_at.desc())).all())
    assignee_ids = list({r.assigned_to for r in rows if r.assigned_to is not None})
    names: dict[UUID, str] = {}
    if assignee_ids:
        profiles = db.scalars(select(Profile).where(Profile.id.in_(assignee_ids))).all()
        names = {p.id: (p.full_name or p.email) for p in profiles}
    return [to_alert_out(row, names) for row in rows]


@router.get("/alerts/{alert_id}", response_model=AlertDetailOut)
def get_alert_detail(
    alert_id: UUID,
    ctx: OrgContext = Depends(get_org_context),
    db: Session = Depends(require_db),
) -> AlertDetailOut:
    """Inspect a single alert including linked security events and incidents."""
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

    raw_event_ids: List[UUID] = []
    if alert.event_id:
        raw_event_ids.append(alert.event_id)
    for eid in alert.linked_event_ids or []:
        try:
            parsed = UUID(str(eid))
            if parsed not in raw_event_ids:
                raw_event_ids.append(parsed)
        except ValueError:
            continue

    linked_events_rows = (
        list(
            db.scalars(
                select(SecurityEvent)
                .where(
                    SecurityEvent.organization_id == ctx.organization.id,
                    SecurityEvent.id.in_(raw_event_ids),
                )
                .order_by(SecurityEvent.occurred_at.desc())
            ).all()
        )
        if raw_event_ids
        else []
    )

    incident_ids = list(
        db.scalars(
            select(IncidentAlert.incident_id).where(
                IncidentAlert.organization_id == ctx.organization.id,
                IncidentAlert.alert_id == alert.id,
            )
        ).all()
    )
    linked_incidents_rows = (
        list(
            db.scalars(
                select(Incident).where(
                    Incident.organization_id == ctx.organization.id,
                    Incident.id.in_(incident_ids),
                )
            ).all()
        )
        if incident_ids
        else []
    )

    rule_name: str | None = None
    if alert.rule_id:
        rule_obj = db.scalar(
            select(CorrelationRule).where(
                CorrelationRule.id == alert.rule_id,
                CorrelationRule.organization_id == ctx.organization.id,
            )
        )
        if rule_obj:
            rule_name = rule_obj.name

    names: dict[UUID, str] = {}
    if alert.assigned_to:
        prof = db.scalar(select(Profile).where(Profile.id == alert.assigned_to))
        if prof:
            names[prof.id] = prof.full_name or prof.email

    base = to_alert_out(alert, names)
    return AlertDetailOut(
        **base.model_dump(),
        rule_name=rule_name,
        linked_events=[
            AlertLinkedEventSummary(
                id=ev.id,
                timestamp=ev.occurred_at,
                source=ev.source,
                hostname=ev.hostname,
                source_ip=str(ev.source_ip) if ev.source_ip else None,
                destination_ip=str(ev.destination_ip) if ev.destination_ip else None,
                event_category=ev.event_category or ev.event_type,
                severity=ev.severity,
                description=ev.description or ev.event_type,
                is_synthetic=ev.is_synthetic,
            )
            for ev in linked_events_rows
        ],
        linked_incidents=[
            AlertLinkedIncidentSummary(
                id=inc.id,
                case_number=inc.case_number,
                title=inc.title,
                severity=inc.severity,
                status=inc.status,
            )
            for inc in linked_incidents_rows
        ],
    )


@router.patch("/alerts/{alert_id}", response_model=AlertOut)
def update_alert_status(
    alert_id: UUID,
    request: Request,
    payload: AlertUpdateRequest,
    ctx: OrgContext = Depends(require_roles("administrator", "soc_analyst")),
    db: Session = Depends(require_db),
) -> AlertOut:
    """Triage, assign, annotate, or mark false positive on an alert."""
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

    if payload.unassign:
        alert.assigned_to = None
    elif payload.assigned_to is not None:
        validate_org_assignee(db, ctx.organization.id, payload.assigned_to)
        alert.assigned_to = payload.assigned_to

    if payload.analyst_notes is not None:
        alert.analyst_notes = payload.analyst_notes.strip()

    if payload.is_false_positive is not None:
        alert.is_false_positive = payload.is_false_positive
        if payload.is_false_positive and payload.status is None:
            alert.status = "false_positive"
        elif not payload.is_false_positive and alert.status == "false_positive":
            alert.status = payload.status or "triaged"

    if payload.false_positive_reason is not None:
        alert.false_positive_reason = payload.false_positive_reason.strip()

    if payload.status is not None:
        alert.status = payload.status
        if payload.status == "false_positive":
            alert.is_false_positive = True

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
        metadata={
            "status": alert.status,
            "is_false_positive": alert.is_false_positive,
            "assigned_to": str(alert.assigned_to) if alert.assigned_to else None,
        },
    )

    names: dict[UUID, str] = {}
    if alert.assigned_to:
        prof = db.scalar(select(Profile).where(Profile.id == alert.assigned_to))
        if prof:
            names[prof.id] = prof.full_name or prof.email
    return to_alert_out(alert, names)


@router.post(
    "/alerts/{alert_id}/escalate-incident",
    response_model=IncidentOut,
    status_code=status.HTTP_201_CREATED,
)
def escalate_alert_to_incident(
    alert_id: UUID,
    request: Request,
    payload: AlertEscalateRequest = AlertEscalateRequest(),
    ctx: OrgContext = Depends(require_roles("administrator", "soc_analyst")),
    db: Session = Depends(require_db),
) -> IncidentOut:
    """Promote an alert into a new incident case or link it to an existing incident."""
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

    all_alert_ids = [alert.id, *[aid for aid in payload.additional_alert_ids if aid != alert.id]]

    if payload.incident_id is not None:
        link_alerts_to_incident(
            db,
            organization_id=ctx.organization.id,
            incident_id=payload.incident_id,
            actor_id=ctx.user_id,
            alert_ids=all_alert_ids,
            ip_address=request.client.host if request.client else None,
        )
        inc = db.scalar(
            select(Incident).where(
                Incident.id == payload.incident_id,
                Incident.organization_id == ctx.organization.id,
            )
        )
        assert inc is not None
        linked_cnt = int(
            db.scalar(
                select(func.count(IncidentAlert.id)).where(
                    IncidentAlert.organization_id == ctx.organization.id,
                    IncidentAlert.incident_id == inc.id,
                )
            )
            or 0
        )
        return to_incident_out(inc, linked_alerts_count=linked_cnt)

    default_sev = (
        alert.severity
        if alert.severity in {"low", "medium", "high", "critical"}
        else "high"
    )
    inc_req = IncidentCreateRequest(
        title=(payload.title or f"Escalated Alert: {alert.title}")[:255],
        summary=payload.summary or alert.description,
        severity=payload.severity or default_sev,  # type: ignore[arg-type]
        assigned_to=payload.assigned_to or alert.assigned_to,
        alert_ids=all_alert_ids,
        is_synthetic=alert.is_synthetic,
    )
    return create_incident_case(
        db,
        organization_id=ctx.organization.id,
        actor_id=ctx.user_id,
        payload=inc_req,
        ip_address=request.client.host if request.client else None,
    )


@router.get("/incidents/metrics", response_model=IncidentMetricsOut)
def incident_metrics(
    ctx: OrgContext = Depends(get_org_context),
    db: Session = Depends(require_db),
) -> IncidentMetricsOut:
    """Return incident status and severity distributions for charts."""
    return get_incident_metrics(db, ctx.organization.id)


@router.get("/incidents", response_model=List[IncidentOut])
def list_incidents(
    q: str | None = Query(default=None, max_length=200),
    severity: str | None = Query(default=None),
    inc_status: str | None = Query(default=None, alias="status"),
    is_synthetic: bool | None = Query(default=None),
    ctx: OrgContext = Depends(get_org_context),
    db: Session = Depends(require_db),
) -> List[IncidentOut]:
    """Read searchable/filterable incident cases scoped to the active organization."""
    stmt = select(Incident).where(Incident.organization_id == ctx.organization.id)
    if is_synthetic is not None:
        stmt = stmt.where(Incident.is_synthetic.is_(is_synthetic))
    if severity and severity != "all":
        stmt = stmt.where(Incident.severity == severity.lower())
    if inc_status and inc_status != "all":
        stmt = stmt.where(Incident.status == inc_status.lower())
    if q and q.strip():
        pattern = f"%{q.strip()}%"
        stmt = stmt.where(
            or_(
                Incident.case_number.ilike(pattern),
                Incident.title.ilike(pattern),
                Incident.summary.ilike(pattern),
            )
        )

    rows = list(db.scalars(stmt.order_by(Incident.updated_at.desc())).all())
    assignee_ids = list({r.assigned_to for r in rows if r.assigned_to is not None})
    names: dict[UUID, str] = {}
    if assignee_ids:
        profiles = db.scalars(select(Profile).where(Profile.id.in_(assignee_ids))).all()
        names = {p.id: (p.full_name or p.email) for p in profiles}

    link_counts_rows = db.execute(
        select(IncidentAlert.incident_id, func.count(IncidentAlert.id))
        .where(IncidentAlert.organization_id == ctx.organization.id)
        .group_by(IncidentAlert.incident_id)
    ).all()
    link_counts = {inc_id: int(cnt) for inc_id, cnt in link_counts_rows}

    return [
        to_incident_out(row, names=names, linked_alerts_count=link_counts.get(row.id, 0))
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
    return create_incident_case(
        db,
        organization_id=ctx.organization.id,
        actor_id=ctx.user_id,
        payload=payload,
        ip_address=request.client.host if request.client else None,
    )


@router.get("/incidents/{incident_id}", response_model=IncidentDetailOut)
def get_incident(
    incident_id: UUID,
    ctx: OrgContext = Depends(get_org_context),
    db: Session = Depends(require_db),
) -> IncidentDetailOut:
    """Fetch complete incident investigation case view."""
    return get_incident_detail(
        db,
        organization_id=ctx.organization.id,
        incident_id=incident_id,
    )


@router.patch("/incidents/{incident_id}", response_model=IncidentOut)
def update_incident(
    incident_id: UUID,
    request: Request,
    payload: IncidentUpdateRequest,
    ctx: OrgContext = Depends(require_roles("administrator", "soc_analyst")),
    db: Session = Depends(require_db),
) -> IncidentOut:
    """Transition incident lifecycle stage, assignment, resolution, or PIR."""
    return update_incident_case(
        db,
        organization_id=ctx.organization.id,
        incident_id=incident_id,
        actor_id=ctx.user_id,
        payload=payload,
        ip_address=request.client.host if request.client else None,
    )


@router.post("/incidents/{incident_id}/alerts")
def link_incident_alerts(
    incident_id: UUID,
    request: Request,
    payload: IncidentAlertLinkRequest,
    ctx: OrgContext = Depends(require_roles("administrator", "soc_analyst")),
    db: Session = Depends(require_db),
) -> dict[str, int]:
    """Link organization alerts to an incident investigation."""
    linked_count = link_alerts_to_incident(
        db,
        organization_id=ctx.organization.id,
        incident_id=incident_id,
        actor_id=ctx.user_id,
        alert_ids=payload.alert_ids,
        ip_address=request.client.host if request.client else None,
    )
    return {"linked_count": linked_count}


@router.post(
    "/incidents/{incident_id}/notes",
    response_model=InvestigationNoteOut,
    status_code=status.HTTP_201_CREATED,
)
def create_incident_note(
    incident_id: UUID,
    request: Request,
    payload: InvestigationNoteCreateRequest,
    ctx: OrgContext = Depends(require_roles("administrator", "soc_analyst")),
    db: Session = Depends(require_db),
) -> InvestigationNoteOut:
    """Add an investigation note to an incident case."""
    return add_investigation_note(
        db,
        organization_id=ctx.organization.id,
        incident_id=incident_id,
        actor_id=ctx.user_id,
        payload=payload,
        ip_address=request.client.host if request.client else None,
    )


@router.post("/incidents/{incident_id}/evidence")
def attach_incident_evidence(
    incident_id: UUID,
    request: Request,
    payload: IncidentEvidenceCreateRequest,
    ctx: OrgContext = Depends(require_roles("administrator", "soc_analyst")),
    db: Session = Depends(require_db),
) -> dict[str, object]:
    """Attach a forensic evidence reference or hash to an incident case."""
    refs = add_evidence_reference(
        db,
        organization_id=ctx.organization.id,
        incident_id=incident_id,
        actor_id=ctx.user_id,
        payload=payload,
        ip_address=request.client.host if request.client else None,
    )
    return {"evidence_refs": refs}


@router.post(
    "/incidents/{incident_id}/playbooks/{playbook_key}/execute",
    response_model=PlaybookExecutionOut,
    status_code=status.HTTP_201_CREATED,
)
def run_incident_playbook(
    incident_id: UUID,
    playbook_key: str,
    request: Request,
    payload: PlaybookExecuteRequest = PlaybookExecuteRequest(),
    ctx: OrgContext = Depends(require_roles("administrator", "soc_analyst")),
    db: Session = Depends(require_db),
) -> PlaybookExecutionOut:
    """Execute a defensive response playbook (simulated by default)."""
    return execute_playbook_for_incident(
        db,
        organization_id=ctx.organization.id,
        incident_id=incident_id,
        playbook_key=playbook_key,
        actor_id=ctx.user_id,
        payload=payload,
        ip_address=request.client.host if request.client else None,
    )


@router.post(
    "/incidents/{incident_id}/containment/{execution_id}/approve",
    response_model=PlaybookExecutionOut,
)
def approve_incident_containment(
    incident_id: UUID,
    execution_id: UUID,
    request: Request,
    payload: ContainmentApprovalRequest,
    ctx: OrgContext = Depends(require_roles("administrator")),
    db: Session = Depends(require_db),
) -> PlaybookExecutionOut:
    """Explicit Administrator human approval/rejection for non-simulated containment proposals."""
    return approve_containment_execution(
        db,
        organization_id=ctx.organization.id,
        incident_id=incident_id,
        execution_id=execution_id,
        actor_id=ctx.user_id,
        payload=payload,
        ip_address=request.client.host if request.client else None,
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
