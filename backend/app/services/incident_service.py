"""Incident response lifecycle management, timeline, notes, evidence, and audit history."""

from datetime import datetime, timezone
from typing import Any, Dict, List
from uuid import UUID

from fastapi import HTTPException, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.models.organization import OrganizationMember, Profile
from app.models.soc import (
    Alert,
    AuditLog,
    EvidenceFile,
    Incident,
    IncidentAlert,
    IncidentTimeline,
    InvestigationNote,
    PlaybookExecution,
)
from app.schemas.soc import (
    AlertOut,
    AuditLogOut,
    IncidentCreateRequest,
    IncidentDetailOut,
    IncidentEvidenceCreateRequest,
    IncidentMetricsOut,
    IncidentOut,
    IncidentTimelineEntryOut,
    IncidentUpdateRequest,
    InvestigationNoteCreateRequest,
    InvestigationNoteOut,
)
from app.services.audit_service import record_audit_event
from app.services.playbook_service import to_execution_out

INCIDENT_LIFECYCLE_ORDER = (
    "new",
    "triaged",
    "investigating",
    "containment_proposed",
    "resolved",
    "closed",
)

# Allowed workflow transitions along the Phase 5 lifecycle
ALLOWED_INCIDENT_TRANSITIONS: Dict[str, List[str]] = {
    "new": ["triaged", "investigating", "containment_proposed", "resolved", "closed"],
    "triaged": ["investigating", "containment_proposed", "resolved", "closed"],
    "investigating": ["containment_proposed", "resolved", "closed"],
    "containment_proposed": ["investigating", "resolved", "closed"],
    "resolved": ["closed", "investigating"],
    "closed": ["investigating"],
    # Graceful support for legacy Phase 3 statuses
    "open": ["new", "triaged", "investigating", "containment_proposed", "resolved", "closed"],
    "contained": ["investigating", "resolved", "closed"],
    "eradicated": ["resolved", "closed"],
}


def validate_org_assignee(
    db: Session, organization_id: UUID, assignee_id: UUID | None
) -> UUID | None:
    """Verify assigned user belongs to the active organization."""
    if assignee_id is None:
        return None
    membership = db.scalar(
        select(OrganizationMember).where(
            OrganizationMember.organization_id == organization_id,
            OrganizationMember.user_id == assignee_id,
        )
    )
    if membership is None:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Assigned analyst must be a member of the active organization.",
        )
    return assignee_id


def generate_case_number(db: Session, organization_id: UUID) -> str:
    """Generate a unique sequential case identifier like INC-2026-0042."""
    year = datetime.now(timezone.utc).year
    count = int(
        db.scalar(
            select(func.count(Incident.id)).where(
                Incident.organization_id == organization_id
            )
        )
        or 0
    )
    seq = count + 1
    while True:
        candidate = f"INC-{year}-{seq:04d}"
        exists = db.scalar(
            select(Incident.id).where(
                Incident.organization_id == organization_id,
                Incident.case_number == candidate,
            )
        )
        if exists is None:
            return candidate
        seq += 1


def _profile_lookup(db: Session, user_ids: List[UUID | None]) -> Dict[UUID, str]:
    clean = list({uid for uid in user_ids if uid is not None})
    if not clean:
        return {}
    rows = db.scalars(select(Profile).where(Profile.id.in_(clean))).all()
    return {row.id: (row.full_name or row.email) for row in rows}


def to_alert_out(row: Alert, names: Dict[UUID, str] | None = None) -> AlertOut:
    lookup = names or {}
    return AlertOut(
        id=row.id,
        organization_id=row.organization_id,
        asset_id=row.asset_id,
        event_id=row.event_id,
        rule_id=row.rule_id,
        rule_version=row.rule_version,
        source=row.source,
        alert_category=row.alert_category,
        title=row.title,
        description=row.description,
        severity=row.severity,
        status=row.status,
        confidence_score=row.confidence_score,
        ml_anomaly_score=row.ml_anomaly_score,
        dedup_key=row.dedup_key,
        linked_event_ids=list(row.linked_event_ids or []),
        assigned_to=row.assigned_to,
        assigned_to_name=lookup.get(row.assigned_to) if row.assigned_to else None,
        analyst_notes=row.analyst_notes,
        is_false_positive=row.is_false_positive,
        false_positive_reason=row.false_positive_reason,
        is_synthetic=row.is_synthetic,
        detected_at=row.detected_at,
        updated_at=row.updated_at,
    )


def to_incident_out(
    row: Incident,
    *,
    names: Dict[UUID, str] | None = None,
    linked_alerts_count: int = 0,
) -> IncidentOut:
    lookup = names or {}
    return IncidentOut(
        id=row.id,
        organization_id=row.organization_id,
        case_number=row.case_number,
        title=row.title,
        summary=row.summary,
        severity=row.severity,
        status=row.status,
        assigned_to=row.assigned_to,
        assigned_to_name=lookup.get(row.assigned_to) if row.assigned_to else None,
        created_by=row.created_by,
        source_alert_id=row.source_alert_id,
        correlation_rule_id=row.correlation_rule_id,
        linked_alerts_count=linked_alerts_count,
        is_synthetic=row.is_synthetic,
        resolved_at=row.resolved_at,
        closed_at=row.closed_at,
        created_at=row.created_at,
        updated_at=row.updated_at,
    )


def _link_alerts_internal(
    db: Session,
    *,
    organization_id: UUID,
    incident: Incident,
    alert_ids: List[UUID],
    actor_id: UUID | None,
) -> List[Alert]:
    if not alert_ids:
        return []
    alerts = list(
        db.scalars(
            select(Alert).where(
                Alert.organization_id == organization_id,
                Alert.id.in_(alert_ids),
            )
        ).all()
    )
    if len(alerts) != len(set(alert_ids)):
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="One or more alerts were not found in the active organization.",
        )

    existing_links = set(
        db.scalars(
            select(IncidentAlert.alert_id).where(
                IncidentAlert.organization_id == organization_id,
                IncidentAlert.incident_id == incident.id,
            )
        ).all()
    )

    newly_linked: List[Alert] = []
    for alert in alerts:
        if alert.id in existing_links:
            continue
        db.add(
            IncidentAlert(
                organization_id=organization_id,
                incident_id=incident.id,
                alert_id=alert.id,
                linked_by=actor_id,
            )
        )
        if alert.status in {"new", "triaged"}:
            alert.status = "escalated"
            db.add(alert)
        newly_linked.append(alert)

    if newly_linked:
        db.add(
            IncidentTimeline(
                organization_id=organization_id,
                incident_id=incident.id,
                actor_id=actor_id,
                event_type="ALERTS_LINKED",
                description=(
                    f"Linked {len(newly_linked)} security alert(s) to incident "
                    f"{incident.case_number}."
                ),
                metadata_json={"alert_ids": [str(a.id) for a in newly_linked]},
            )
        )
    return newly_linked


def create_incident_case(
    db: Session,
    *,
    organization_id: UUID,
    actor_id: UUID,
    payload: IncidentCreateRequest,
    ip_address: str | None = None,
) -> IncidentOut:
    """Manually create an incident case in New status and link alerts/evidence."""
    validate_org_assignee(db, organization_id, payload.assigned_to)
    case_number = (
        payload.case_number.strip()
        if payload.case_number
        else generate_case_number(db, organization_id)
    )

    duplicate = db.scalar(
        select(Incident.id).where(
            Incident.organization_id == organization_id,
            Incident.case_number == case_number,
        )
    )
    if duplicate is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Incident case number '{case_number}' already exists.",
        )

    clean_tags = [
        tag.strip()[:40] for tag in (payload.tags or []) if isinstance(tag, str) and tag.strip()
    ][:20]
    category = payload.category.strip() if payload.category and payload.category.strip() else None
    affected_asset = (
        payload.affected_asset.strip()
        if payload.affected_asset and payload.affected_asset.strip()
        else None
    )
    detection_source = (
        payload.detection_source.strip()
        if payload.detection_source and payload.detection_source.strip()
        else None
    )
    initial_note = (
        payload.investigation_notes.strip()
        if payload.investigation_notes and payload.investigation_notes.strip()
        else None
    )

    incident = Incident(
        organization_id=organization_id,
        case_number=case_number,
        title=payload.title.strip(),
        summary=payload.summary.strip() if payload.summary and payload.summary.strip() else None,
        severity=payload.severity,
        status="new",
        assigned_to=payload.assigned_to,
        created_by=actor_id,
        source_alert_id=payload.alert_ids[0] if payload.alert_ids else None,
        evidence_refs=list(payload.evidence_refs),
        is_synthetic=payload.is_synthetic,
    )
    db.add(incident)
    db.flush()

    created_meta: Dict[str, Any] = {
        "case_number": incident.case_number,
        "severity": incident.severity,
    }
    if category:
        created_meta["category"] = category
    if affected_asset:
        created_meta["affected_asset"] = affected_asset
    if detection_source:
        created_meta["detection_source"] = detection_source
    if clean_tags:
        created_meta["tags"] = clean_tags

    details_parts = [
        f"Incident {incident.case_number} created manually in 'new' stage "
        f"(severity: {incident.severity})."
    ]
    if category:
        details_parts.append(f"Category: {category}.")
    if affected_asset:
        details_parts.append(f"Affected asset: {affected_asset}.")
    if detection_source:
        details_parts.append(f"Source: {detection_source}.")

    db.add(
        IncidentTimeline(
            organization_id=organization_id,
            incident_id=incident.id,
            actor_id=actor_id,
            event_type="INCIDENT_CREATED",
            description=" ".join(details_parts),
            metadata_json=created_meta,
        )
    )

    if initial_note:
        db.add(
            InvestigationNote(
                organization_id=organization_id,
                incident_id=incident.id,
                author_id=actor_id,
                content=initial_note,
                is_pinned=True,
            )
        )

    linked = _link_alerts_internal(
        db,
        organization_id=organization_id,
        incident=incident,
        alert_ids=payload.alert_ids,
        actor_id=actor_id,
    )
    if any(a.is_synthetic for a in linked):
        incident.is_synthetic = True
        db.add(incident)

    db.commit()
    db.refresh(incident)

    record_audit_event(
        db,
        organization_id=organization_id,
        actor_id=actor_id,
        action="INCIDENT_CREATED",
        resource_type="incident",
        resource_id=incident.id,
        ip_address=ip_address,
        metadata={
            **created_meta,
            "linked_alerts": len(linked),
            "has_initial_note": bool(initial_note),
        },
    )

    names = _profile_lookup(db, [incident.assigned_to])
    return to_incident_out(incident, names=names, linked_alerts_count=len(linked))


def auto_create_incident_from_alert(
    db: Session,
    *,
    organization_id: UUID,
    alert: Alert,
    rule_id: UUID,
    rule_name: str,
    rule_version: int,
    incident_severity: str,
    playbook_key: str | None = None,
) -> Incident:
    """Create an incident automatically when a correlation rule requests auto-escalation."""
    case_number = generate_case_number(db, organization_id)
    now = datetime.now(timezone.utc)
    prefix = "[Synthetic] " if alert.is_synthetic else ""

    evidence_snapshot: List[Dict[str, Any]] = [
        {
            "id": f"evd-auto-{str(alert.id)[:8]}",
            "title": f"Correlated events for {rule_name} (v{rule_version})",
            "artifact_type": "event_ref",
            "reference": f"alert:{alert.id} | events:{len(alert.linked_event_ids)}",
            "sha256_hash": None,
            "notes": "Auto-attached from correlation rule trigger.",
            "attached_at": now.isoformat(),
        }
    ]

    incident = Incident(
        organization_id=organization_id,
        case_number=case_number,
        title=f"{prefix}{alert.title}",
        summary=(
            f"Automatically escalated from correlation rule '{rule_name}' (v{rule_version}). "
            f"{alert.description or ''}"
        ).strip(),
        severity=incident_severity,
        status="new",
        source_alert_id=alert.id,
        correlation_rule_id=rule_id,
        evidence_refs=evidence_snapshot,
        is_synthetic=alert.is_synthetic,
    )
    db.add(incident)
    db.flush()

    db.add(
        IncidentAlert(
            organization_id=organization_id,
            incident_id=incident.id,
            alert_id=alert.id,
        )
    )
    alert.status = "escalated"
    db.add(alert)

    db.add(
        IncidentTimeline(
            organization_id=organization_id,
            incident_id=incident.id,
            actor_id=None,
            event_type="INCIDENT_AUTO_CREATED",
            description=(
                f"Auto-created incident {case_number} from correlation rule "
                f"'{rule_name}' v{rule_version} (recommended playbook: "
                f"{playbook_key or 'suspicious_authentication'})."
            ),
            metadata_json={
                "rule_id": str(rule_id),
                "rule_name": rule_name,
                "rule_version": rule_version,
                "alert_id": str(alert.id),
                "playbook_key": playbook_key,
            },
            occurred_at=now,
        )
    )
    db.flush()

    record_audit_event(
        db,
        organization_id=organization_id,
        actor_id=None,
        action="INCIDENT_AUTO_CREATED",
        resource_type="incident",
        resource_id=incident.id,
        metadata={
            "case_number": case_number,
            "rule_id": str(rule_id),
            "alert_id": str(alert.id),
            "is_synthetic": alert.is_synthetic,
        },
    )
    return incident


def update_incident_case(
    db: Session,
    *,
    organization_id: UUID,
    incident_id: UUID,
    actor_id: UUID,
    payload: IncidentUpdateRequest,
    ip_address: str | None = None,
) -> IncidentOut:
    """Update incident status, severity, assignee, resolution, and post-incident review."""
    incident = db.scalar(
        select(Incident).where(
            Incident.id == incident_id,
            Incident.organization_id == organization_id,
        )
    )
    if incident is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Incident not found in active organization.",
        )

    changes: List[str] = []
    now = datetime.now(timezone.utc)

    if payload.status is not None and payload.status != incident.status:
        allowed = ALLOWED_INCIDENT_TRANSITIONS.get(incident.status, [])
        if payload.status not in allowed:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=(
                    f"Invalid lifecycle transition '{incident.status}' -> '{payload.status}'. "
                    f"Allowed next stages: {allowed}"
                ),
            )
        old_status = incident.status
        incident.status = payload.status
        if payload.status == "resolved" and incident.resolved_at is None:
            incident.resolved_at = now
        if payload.status == "closed":
            if incident.resolved_at is None:
                incident.resolved_at = now
            incident.closed_at = now
        changes.append(f"Status transitioned {old_status} -> {payload.status}")
        db.add(
            IncidentTimeline(
                organization_id=organization_id,
                incident_id=incident.id,
                actor_id=actor_id,
                event_type="STATUS_TRANSITION",
                description=(
                    f"Lifecycle stage transitioned from '{old_status}' to '{payload.status}'."
                ),
                metadata_json={"from_status": old_status, "to_status": payload.status},
                occurred_at=now,
            )
        )

    if payload.severity is not None and payload.severity != incident.severity:
        old_sev = incident.severity
        incident.severity = payload.severity
        changes.append(f"Severity updated {old_sev} -> {payload.severity}")

    if payload.unassign:
        incident.assigned_to = None
        changes.append("Assignee cleared")
    elif payload.assigned_to is not None and payload.assigned_to != incident.assigned_to:
        validate_org_assignee(db, organization_id, payload.assigned_to)
        incident.assigned_to = payload.assigned_to
        changes.append(f"Assigned to analyst {payload.assigned_to}")
        db.add(
            IncidentTimeline(
                organization_id=organization_id,
                incident_id=incident.id,
                actor_id=actor_id,
                event_type="ANALYST_ASSIGNED",
                description="SOC analyst ownership updated.",
                metadata_json={"assigned_to": str(payload.assigned_to)},
                occurred_at=now,
            )
        )

    if payload.summary is not None:
        incident.summary = payload.summary
    if payload.resolution_summary is not None:
        incident.resolution_summary = payload.resolution_summary
        changes.append("Resolution summary updated")
    if payload.root_cause is not None:
        incident.root_cause = payload.root_cause
    if payload.lessons_learned is not None:
        incident.lessons_learned = payload.lessons_learned
    if payload.post_incident_review is not None:
        incident.post_incident_review = payload.post_incident_review
        changes.append("Post-incident review updated")
        db.add(
            IncidentTimeline(
                organization_id=organization_id,
                incident_id=incident.id,
                actor_id=actor_id,
                event_type="POST_INCIDENT_REVIEW_UPDATED",
                description="Post-incident review findings documented.",
                metadata_json={"has_root_cause": bool(incident.root_cause)},
                occurred_at=now,
            )
        )

    db.add(incident)
    db.commit()
    db.refresh(incident)

    record_audit_event(
        db,
        organization_id=organization_id,
        actor_id=actor_id,
        action="INCIDENT_UPDATED",
        resource_type="incident",
        resource_id=incident.id,
        ip_address=ip_address,
        metadata={"status": incident.status, "changes": changes},
    )

    names = _profile_lookup(db, [incident.assigned_to])
    linked_count = int(
        db.scalar(
            select(func.count(IncidentAlert.id)).where(
                IncidentAlert.organization_id == organization_id,
                IncidentAlert.incident_id == incident.id,
            )
        )
        or 0
    )
    return to_incident_out(incident, names=names, linked_alerts_count=linked_count)


def add_investigation_note(
    db: Session,
    *,
    organization_id: UUID,
    incident_id: UUID,
    actor_id: UUID,
    payload: InvestigationNoteCreateRequest,
    ip_address: str | None = None,
) -> InvestigationNoteOut:
    """Append an analyst investigation note to an incident."""
    incident = db.scalar(
        select(Incident).where(
            Incident.id == incident_id,
            Incident.organization_id == organization_id,
        )
    )
    if incident is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Incident not found in active organization.",
        )

    note = InvestigationNote(
        organization_id=organization_id,
        incident_id=incident.id,
        author_id=actor_id,
        content=payload.content.strip(),
        is_pinned=payload.is_pinned,
    )
    db.add(note)
    db.add(
        IncidentTimeline(
            organization_id=organization_id,
            incident_id=incident.id,
            actor_id=actor_id,
            event_type="NOTE_ADDED",
            description=f"Investigation note added: {payload.content.strip()[:120]}",
            metadata_json={"is_pinned": payload.is_pinned},
        )
    )
    db.commit()
    db.refresh(note)

    record_audit_event(
        db,
        organization_id=organization_id,
        actor_id=actor_id,
        action="INCIDENT_NOTE_ADDED",
        resource_type="incident",
        resource_id=incident.id,
        ip_address=ip_address,
        metadata={"note_id": str(note.id), "is_pinned": note.is_pinned},
    )

    names = _profile_lookup(db, [note.author_id])
    return InvestigationNoteOut(
        id=note.id,
        incident_id=note.incident_id,
        author_id=note.author_id,
        author_name=names.get(note.author_id) if note.author_id else None,
        content=note.content,
        is_pinned=note.is_pinned,
        created_at=note.created_at,
        updated_at=note.updated_at,
    )


def add_evidence_reference(
    db: Session,
    *,
    organization_id: UUID,
    incident_id: UUID,
    actor_id: UUID,
    payload: IncidentEvidenceCreateRequest,
    ip_address: str | None = None,
) -> List[Dict[str, Any]]:
    """Attach a structured evidence reference or cryptographic hash to an incident."""
    incident = db.scalar(
        select(Incident).where(
            Incident.id == incident_id,
            Incident.organization_id == organization_id,
        )
    )
    if incident is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Incident not found in active organization.",
        )

    now = datetime.now(timezone.utc)
    entry = {
        "id": f"evd-{int(now.timestamp())}-{len(incident.evidence_refs or []) + 1}",
        "title": payload.title.strip(),
        "artifact_type": payload.artifact_type,
        "reference": payload.reference.strip(),
        "sha256_hash": payload.sha256_hash.strip() if payload.sha256_hash else None,
        "notes": payload.notes.strip() if payload.notes else None,
        "attached_by": str(actor_id),
        "attached_at": now.isoformat(),
    }
    updated_refs = list(incident.evidence_refs or [])
    updated_refs.append(entry)
    incident.evidence_refs = updated_refs
    db.add(incident)
    db.add(
        IncidentTimeline(
            organization_id=organization_id,
            incident_id=incident.id,
            actor_id=actor_id,
            event_type="EVIDENCE_ATTACHED",
            description=(
                f"Evidence reference attached: {entry['title']} ({entry['artifact_type']})."
            ),
            metadata_json={"reference": entry["reference"], "sha256_hash": entry["sha256_hash"]},
            occurred_at=now,
        )
    )
    db.commit()
    db.refresh(incident)

    record_audit_event(
        db,
        organization_id=organization_id,
        actor_id=actor_id,
        action="INCIDENT_EVIDENCE_ATTACHED",
        resource_type="incident",
        resource_id=incident.id,
        ip_address=ip_address,
        metadata={"title": entry["title"], "artifact_type": entry["artifact_type"]},
    )
    return list(incident.evidence_refs or [])


def link_alerts_to_incident(
    db: Session,
    *,
    organization_id: UUID,
    incident_id: UUID,
    actor_id: UUID,
    alert_ids: List[UUID],
    ip_address: str | None = None,
) -> int:
    """Link one or more organization alerts to an existing incident."""
    incident = db.scalar(
        select(Incident).where(
            Incident.id == incident_id,
            Incident.organization_id == organization_id,
        )
    )
    if incident is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Incident not found in active organization.",
        )

    newly_linked = _link_alerts_internal(
        db,
        organization_id=organization_id,
        incident=incident,
        alert_ids=alert_ids,
        actor_id=actor_id,
    )
    db.commit()

    if newly_linked:
        record_audit_event(
            db,
            organization_id=organization_id,
            actor_id=actor_id,
            action="INCIDENT_ALERTS_LINKED",
            resource_type="incident",
            resource_id=incident.id,
            ip_address=ip_address,
            metadata={"alert_ids": [str(a.id) for a in newly_linked]},
        )
    return len(newly_linked)


def get_incident_detail(
    db: Session,
    *,
    organization_id: UUID,
    incident_id: UUID,
) -> IncidentDetailOut:
    """Assemble full incident investigation payload (timeline, alerts, playbooks, audit)."""
    incident = db.scalar(
        select(Incident).where(
            Incident.id == incident_id,
            Incident.organization_id == organization_id,
        )
    )
    if incident is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Incident not found in active organization.",
        )

    linked_alert_ids = list(
        db.scalars(
            select(IncidentAlert.alert_id).where(
                IncidentAlert.organization_id == organization_id,
                IncidentAlert.incident_id == incident.id,
            )
        ).all()
    )
    if incident.source_alert_id and incident.source_alert_id not in linked_alert_ids:
        linked_alert_ids.append(incident.source_alert_id)

    alerts = (
        list(
            db.scalars(
                select(Alert)
                .where(
                    Alert.organization_id == organization_id,
                    Alert.id.in_(linked_alert_ids),
                )
                .order_by(Alert.detected_at.desc())
            ).all()
        )
        if linked_alert_ids
        else []
    )

    timeline_rows = list(
        db.scalars(
            select(IncidentTimeline)
            .where(
                IncidentTimeline.organization_id == organization_id,
                IncidentTimeline.incident_id == incident.id,
            )
            .order_by(IncidentTimeline.occurred_at.asc())
        ).all()
    )

    note_rows = list(
        db.scalars(
            select(InvestigationNote)
            .where(
                InvestigationNote.organization_id == organization_id,
                InvestigationNote.incident_id == incident.id,
            )
            .order_by(InvestigationNote.is_pinned.desc(), InvestigationNote.created_at.desc())
        ).all()
    )

    execution_rows = list(
        db.scalars(
            select(PlaybookExecution)
            .where(
                PlaybookExecution.organization_id == organization_id,
                PlaybookExecution.incident_id == incident.id,
            )
            .order_by(PlaybookExecution.created_at.desc())
        ).all()
    )

    evidence_file_rows = list(
        db.scalars(
            select(EvidenceFile).where(
                EvidenceFile.organization_id == organization_id,
                EvidenceFile.incident_id == incident.id,
            )
        ).all()
    )

    audit_rows = list(
        db.scalars(
            select(AuditLog)
            .where(
                AuditLog.organization_id == organization_id,
                AuditLog.resource_type == "incident",
                AuditLog.resource_id == incident.id,
            )
            .order_by(AuditLog.created_at.desc())
            .limit(100)
        ).all()
    )

    all_user_ids: List[UUID | None] = [incident.assigned_to]
    all_user_ids.extend([a.assigned_to for a in alerts])
    all_user_ids.extend([t.actor_id for t in timeline_rows])
    all_user_ids.extend([n.author_id for n in note_rows])
    all_user_ids.extend([ex.executed_by for ex in execution_rows])
    all_user_ids.extend([ex.approved_by for ex in execution_rows])
    names = _profile_lookup(db, all_user_ids)

    combined_evidence = list(incident.evidence_refs or [])
    for ef in evidence_file_rows:
        combined_evidence.append(
            {
                "id": str(ef.id),
                "title": ef.file_name,
                "artifact_type": ef.artifact_type,
                "reference": f"{ef.storage_bucket}/{ef.storage_path}",
                "sha256_hash": None,
                "notes": f"Uploaded forensic artifact ({ef.file_size_bytes} bytes)",
                "attached_at": ef.uploaded_at.isoformat(),
            }
        )

    base = to_incident_out(incident, names=names, linked_alerts_count=len(alerts))
    return IncidentDetailOut(
        **base.model_dump(),
        resolution_summary=incident.resolution_summary,
        post_incident_review=incident.post_incident_review,
        root_cause=incident.root_cause,
        lessons_learned=incident.lessons_learned,
        evidence_refs=combined_evidence,
        allowed_transitions=ALLOWED_INCIDENT_TRANSITIONS.get(incident.status, []),
        linked_alerts=[to_alert_out(a, names) for a in alerts],
        timeline=[
            IncidentTimelineEntryOut(
                id=t.id,
                incident_id=t.incident_id,
                actor_id=t.actor_id,
                actor_name=names.get(t.actor_id) if t.actor_id else "System / Correlation",
                event_type=t.event_type,
                description=t.description,
                metadata=dict(t.metadata_json or {}),
                occurred_at=t.occurred_at,
            )
            for t in timeline_rows
        ],
        notes=[
            InvestigationNoteOut(
                id=n.id,
                incident_id=n.incident_id,
                author_id=n.author_id,
                author_name=names.get(n.author_id) if n.author_id else "SOC Analyst",
                content=n.content,
                is_pinned=n.is_pinned,
                created_at=n.created_at,
                updated_at=n.updated_at,
            )
            for n in note_rows
        ],
        playbook_executions=[to_execution_out(ex, names) for ex in execution_rows],
        audit_history=[
            AuditLogOut(
                id=a.id,
                organization_id=a.organization_id,
                actor_id=a.actor_id,
                action=a.action,
                resource_type=a.resource_type,
                resource_id=a.resource_id,
                outcome=a.outcome,
                metadata=dict(a.metadata_json or {}),
                created_at=a.created_at,
            )
            for a in audit_rows
        ],
    )


def get_incident_metrics(db: Session, organization_id: UUID) -> IncidentMetricsOut:
    """Compute incident status & severity breakdown for charts."""
    rows = list(
        db.scalars(
            select(Incident).where(Incident.organization_id == organization_id)
        ).all()
    )
    by_status = {stage: 0 for stage in INCIDENT_LIFECYCLE_ORDER}
    by_severity = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for row in rows:
        normalized_status = row.status
        if normalized_status == "open":
            normalized_status = "new"
        elif normalized_status == "contained":
            normalized_status = "containment_proposed"
        elif normalized_status == "eradicated":
            normalized_status = "resolved"
        if normalized_status in by_status:
            by_status[normalized_status] += 1
        if row.severity in by_severity:
            by_severity[row.severity] += 1

    sim_count = int(
        db.scalar(
            select(func.count(PlaybookExecution.id)).where(
                PlaybookExecution.organization_id == organization_id,
                PlaybookExecution.execution_mode == "simulated",
            )
        )
        or 0
    )
    pending_count = int(
        db.scalar(
            select(func.count(PlaybookExecution.id)).where(
                PlaybookExecution.organization_id == organization_id,
                PlaybookExecution.status == "pending_approval",
            )
        )
        or 0
    )
    return IncidentMetricsOut(
        total=len(rows),
        by_status=by_status,
        by_severity=by_severity,
        simulated_containments_count=sim_count,
        pending_approvals_count=pending_count,
    )
