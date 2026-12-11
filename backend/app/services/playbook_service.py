"""Defensive SOC response playbooks and human-gated simulated containment."""

from datetime import datetime, timezone
from typing import Any, Dict, List
from uuid import UUID

from fastapi import HTTPException, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.organization import Profile
from app.models.soc import Incident, IncidentTimeline, PlaybookExecution, ResponsePlaybook
from app.schemas.soc import (
    ContainmentApprovalRequest,
    PlaybookExecuteRequest,
    PlaybookExecutionOut,
    ResponsePlaybookOut,
)
from app.services.audit_service import record_audit_event

DEFAULT_PLAYBOOKS: List[Dict[str, Any]] = [
    {
        "playbook_key": "suspicious_authentication",
        "name": "Suspicious Authentication & Credential Brute-Force Response",
        "category": "suspicious_authentication",
        "description": (
            "Defensive containment guidance for SSH/RDP/IdP brute-force and "
            "anomalous login bursts. Containment actions simulate session lockouts "
            "and firewall advisory rules unless human-approved."
        ),
        "steps": [
            {
                "step_number": 1,
                "title": "Verify Source IP & Targeted Identities",
                "action_type": "triage",
                "description": (
                    "Correlate auth.log or Windows Event ID 4625 records across "
                    "targeted accounts and verify whether MFA is enforced."
                ),
                "requires_approval": False,
            },
            {
                "step_number": 2,
                "title": "Simulate Session Revocation & Rate-Limit Rule",
                "action_type": "simulated_containment",
                "description": (
                    "Prepare dry-run SSH/SSO lockout and temporary rate-limit policy "
                    "without altering production firewall rules automatically."
                ),
                "requires_approval": True,
            },
            {
                "step_number": 3,
                "title": "Preserve Authentication Telemetry Snapshot",
                "action_type": "evidence",
                "description": (
                    "Export matching login telemetry and hash digest reference into "
                    "the incident evidence log."
                ),
                "requires_approval": False,
            },
            {
                "step_number": 4,
                "title": "Human Approval for Account Reset / Advisory Block",
                "action_type": "human_approval_gate",
                "description": (
                    "Require explicit SOC operator approval before submitting any "
                    "account credential reset or perimeter IP block ticket."
                ),
                "requires_approval": True,
            },
        ],
    },
    {
        "playbook_key": "file_integrity",
        "name": "Unexpected File Integrity Change Triage",
        "category": "file_integrity",
        "description": (
            "Non-destructive forensic triage for Wazuh syscheck or Linux FIM alerts "
            "highlighting unexpected binary or configuration modifications."
        ),
        "steps": [
            {
                "step_number": 1,
                "title": "Compare SHA-256 Digest Against Known Baseline",
                "action_type": "triage",
                "description": (
                    "Validate file checksum delta and check recent package manager "
                    "or deployment change tickets."
                ),
                "requires_approval": False,
            },
            {
                "step_number": 2,
                "title": "Simulate Host Quarantine Flag",
                "action_type": "simulated_containment",
                "description": (
                    "Mark host quarantine candidate in simulated containment ledger "
                    "without disconnecting live production agents automatically."
                ),
                "requires_approval": True,
            },
            {
                "step_number": 3,
                "title": "Collect Read-Only Process & LSOF Snapshot",
                "action_type": "evidence",
                "description": (
                    "Document active process metadata and open handles referencing the "
                    "modified path."
                ),
                "requires_approval": False,
            },
            {
                "step_number": 4,
                "title": "Human Approval for Controlled Remediation",
                "action_type": "human_approval_gate",
                "description": (
                    "Require human sign-off prior to restoring immutable configuration "
                    "backups or isolating the host network interface."
                ),
                "requires_approval": True,
            },
        ],
    },
    {
        "playbook_key": "phishing_indicators",
        "name": "Phishing Indicator & Suspicious Payload Triage",
        "category": "phishing_indicators",
        "description": (
            "Defensive response workflow for credential-harvesting links, malicious "
            "attachments, and suspicious user-agent or email delivery indicators."
        ),
        "steps": [
            {
                "step_number": 1,
                "title": "Extract & Defang Indicator Artifacts",
                "action_type": "triage",
                "description": (
                    "Normalize sender domains, URLs, and attachment hashes against "
                    "organization threat intelligence feeds."
                ),
                "requires_approval": False,
            },
            {
                "step_number": 2,
                "title": "Simulate Mailbox Purge & DNS Sinkhole Advisory",
                "action_type": "simulated_containment",
                "description": (
                    "Stage dry-run email quarantine scope and DNS sinkhole list without "
                    "deleting user mailboxes automatically."
                ),
                "requires_approval": True,
            },
            {
                "step_number": 3,
                "title": "Sweep Endpoints for Follow-On Execution",
                "action_type": "investigation",
                "description": (
                    "Verify whether any recipient workstation spawned suspicious "
                    "script interpreters or outbound connections."
                ),
                "requires_approval": False,
            },
            {
                "step_number": 4,
                "title": "Human Approval for Domain Blocklist Enforcement",
                "action_type": "human_approval_gate",
                "description": (
                    "Require human review before publishing domain blocks or "
                    "revoking potentially impacted OAuth sessions."
                ),
                "requires_approval": True,
            },
        ],
    },
    {
        "playbook_key": "unusual_network_activity",
        "name": "Unusual Network Activity & Egress Anomaly Response",
        "category": "unusual_network_activity",
        "description": (
            "Structured investigation and simulated egress throttling workflow for "
            "Snort NIDS alerts, port sweeps, and anomalous outbound transfers."
        ),
        "steps": [
            {
                "step_number": 1,
                "title": "Profile Top Talkers & Protocol Deviations",
                "action_type": "triage",
                "description": (
                    "Inspect source/destination IPs, port ranges, and Snort signature "
                    "priorities within the detection window."
                ),
                "requires_approval": False,
            },
            {
                "step_number": 2,
                "title": "Simulate Egress ACL & Flow Throttling",
                "action_type": "simulated_containment",
                "description": (
                    "Generate dry-run ACL candidate rule without pushing live router "
                    "or firewall changes automatically."
                ),
                "requires_approval": True,
            },
            {
                "step_number": 3,
                "title": "Reference PCAP Window in Evidence Vault",
                "action_type": "evidence",
                "description": (
                    "Attach flow metadata and packet capture hash reference to the "
                    "active incident record."
                ),
                "requires_approval": False,
            },
            {
                "step_number": 4,
                "title": "Human Approval for Perimeter ACL Change",
                "action_type": "human_approval_gate",
                "description": (
                    "Require administrator approval before scheduling any real "
                    "network isolation or perimeter ACL enforcement."
                ),
                "requires_approval": True,
            },
        ],
    },
]

_SIMULATED_SAFETY_NOTICE = (
    "SIMULATED CONTAINMENT ONLY — Default non-destructive simulation completed. "
    "No host deletion, account lockout, or automated firewall blocking was executed."
)

_APPROVAL_REQUIRED_NOTICE = (
    "HUMAN APPROVAL REQUIRED — Real containment recommendations remain paused in "
    "pending_approval state until explicitly approved by an authorized operator."
)


def ensure_default_playbooks(db: Session, organization_id: UUID) -> List[ResponsePlaybook]:
    """Ensure the organization has the 4 defensive response playbooks seeded."""
    existing = list(
        db.scalars(
            select(ResponsePlaybook)
            .where(ResponsePlaybook.organization_id == organization_id)
            .order_by(ResponsePlaybook.category.asc())
        ).all()
    )
    existing_keys = {pb.playbook_key for pb in existing}
    created_any = False
    for template in DEFAULT_PLAYBOOKS:
        if template["playbook_key"] not in existing_keys:
            pb = ResponsePlaybook(
                organization_id=organization_id,
                playbook_key=template["playbook_key"],
                name=template["name"],
                category=template["category"],
                description=template["description"],
                steps=template["steps"],
                is_enabled=True,
            )
            db.add(pb)
            created_any = True
    if created_any:
        db.commit()
        existing = list(
            db.scalars(
                select(ResponsePlaybook)
                .where(ResponsePlaybook.organization_id == organization_id)
                .order_by(ResponsePlaybook.category.asc())
            ).all()
        )
    return existing


def to_playbook_out(row: ResponsePlaybook) -> ResponsePlaybookOut:
    return ResponsePlaybookOut(
        id=row.id,
        organization_id=row.organization_id,
        playbook_key=row.playbook_key,
        name=row.name,
        category=row.category,
        description=row.description,
        steps=list(row.steps or []),
        is_enabled=row.is_enabled,
        created_at=row.created_at,
        updated_at=row.updated_at,
    )


def _profile_name_map(db: Session, user_ids: List[UUID | None]) -> Dict[UUID, str]:
    clean_ids = [uid for uid in user_ids if uid is not None]
    if not clean_ids:
        return {}
    rows = db.scalars(select(Profile).where(Profile.id.in_(clean_ids))).all()
    return {row.id: (row.full_name or row.email) for row in rows}


def to_execution_out(
    row: PlaybookExecution,
    names: Dict[UUID, str] | None = None,
) -> PlaybookExecutionOut:
    lookup = names or {}
    return PlaybookExecutionOut(
        id=row.id,
        incident_id=row.incident_id,
        playbook_key=row.playbook_key,
        action_name=row.action_name,
        target=row.target,
        execution_mode=row.execution_mode,
        status=row.status,
        requires_human_approval=row.requires_human_approval,
        approved_by=row.approved_by,
        approved_by_name=lookup.get(row.approved_by) if row.approved_by else None,
        approved_at=row.approved_at,
        executed_by=row.executed_by,
        executed_by_name=lookup.get(row.executed_by) if row.executed_by else None,
        result_summary=row.result_summary,
        safety_notice=row.safety_notice,
        created_at=row.created_at,
    )


def execute_playbook_for_incident(
    db: Session,
    *,
    organization_id: UUID,
    incident_id: UUID,
    playbook_key: str,
    actor_id: UUID,
    payload: PlaybookExecuteRequest,
    ip_address: str | None = None,
) -> PlaybookExecutionOut:
    """Execute a defensive playbook in simulated mode or stage a human-approval request."""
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

    ensure_default_playbooks(db, organization_id)
    playbook = db.scalar(
        select(ResponsePlaybook).where(
            ResponsePlaybook.organization_id == organization_id,
            ResponsePlaybook.playbook_key == playbook_key,
        )
    )
    if playbook is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Defensive playbook '{playbook_key}' not found.",
        )
    if not playbook.is_enabled:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Playbook '{playbook_key}' is currently disabled.",
        )

    target_label = payload.target.strip() if payload.target else f"case:{incident.case_number}"
    now = datetime.now(timezone.utc)

    if payload.execution_mode == "simulated":
        exec_status = "simulated_completed"
        exec_mode = "simulated"
        safety_notice = _SIMULATED_SAFETY_NOTICE
        summary = (
            f"[SIMULATED] Executed {len(playbook.steps)} defensive steps from "
            f"'{playbook.name}' against target '{target_label}'."
        )
        timeline_type = "CONTAINMENT_SIMULATED"
        audit_action = "PLAYBOOK_SIMULATED"
    else:
        exec_status = "pending_approval"
        exec_mode = "approved_action"
        safety_notice = _APPROVAL_REQUIRED_NOTICE
        summary = (
            f"[APPROVAL REQUIRED] Containment proposal queued for '{playbook.name}' "
            f"targeting '{target_label}'. Awaiting authorized human sign-off."
        )
        timeline_type = "CONTAINMENT_APPROVAL_REQUESTED"
        audit_action = "CONTAINMENT_APPROVAL_REQUESTED"

    if payload.notes:
        summary = f"{summary} Analyst note: {payload.notes.strip()}"

    execution = PlaybookExecution(
        organization_id=organization_id,
        incident_id=incident.id,
        playbook_id=playbook.id,
        playbook_key=playbook.playbook_key,
        action_name=playbook.name,
        target=target_label,
        execution_mode=exec_mode,
        status=exec_status,
        requires_human_approval=True,
        executed_by=actor_id,
        result_summary=summary,
        safety_notice=safety_notice,
    )
    db.add(execution)

    # Move new/triaged/investigating cases into containment_proposed when containment workflow runs
    if incident.status in {"new", "triaged", "investigating", "open"}:
        incident.status = "containment_proposed"
        db.add(incident)

    timeline = IncidentTimeline(
        organization_id=organization_id,
        incident_id=incident.id,
        actor_id=actor_id,
        event_type=timeline_type,
        description=summary,
        metadata_json={
            "playbook_key": playbook.playbook_key,
            "execution_mode": exec_mode,
            "status": exec_status,
            "target": target_label,
            "simulated": payload.execution_mode == "simulated",
        },
        occurred_at=now,
    )
    db.add(timeline)
    db.commit()
    db.refresh(execution)

    record_audit_event(
        db,
        organization_id=organization_id,
        actor_id=actor_id,
        action=audit_action,
        resource_type="incident",
        resource_id=incident.id,
        ip_address=ip_address,
        metadata={
            "execution_id": str(execution.id),
            "playbook_key": playbook.playbook_key,
            "execution_mode": exec_mode,
            "status": exec_status,
            "target": target_label,
        },
    )

    names = _profile_name_map(db, [execution.executed_by, execution.approved_by])
    return to_execution_out(execution, names)


def approve_containment_execution(
    db: Session,
    *,
    organization_id: UUID,
    incident_id: UUID,
    execution_id: UUID,
    actor_id: UUID,
    payload: ContainmentApprovalRequest,
    ip_address: str | None = None,
) -> PlaybookExecutionOut:
    """Record explicit human approval or rejection for a pending containment proposal."""
    execution = db.scalar(
        select(PlaybookExecution).where(
            PlaybookExecution.id == execution_id,
            PlaybookExecution.incident_id == incident_id,
            PlaybookExecution.organization_id == organization_id,
        )
    )
    if execution is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Containment execution proposal not found.",
        )

    if execution.status != "pending_approval":
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Containment entry is already in '{execution.status}' status.",
        )

    now = datetime.now(timezone.utc)
    execution.approved_by = actor_id
    execution.approved_at = now
    note_suffix = (
        f" Review notes: {payload.approval_notes.strip()}" if payload.approval_notes else ""
    )

    if payload.approved:
        execution.status = "approved_executed"
        execution.safety_notice = (
            "Human-approved defensive containment recommendation recorded safely "
            "(non-destructive audit execution; no OS/system deletion performed)."
        )
        execution.result_summary = (
            f"[HUMAN APPROVED] Defensive recommendation '{execution.action_name}' "
            f"approved for target '{execution.target}'.{note_suffix}"
        )
        timeline_type = "CONTAINMENT_HUMAN_APPROVED"
        audit_action = "CONTAINMENT_HUMAN_APPROVED"
    else:
        execution.status = "rejected"
        execution.safety_notice = (
            "Containment proposal rejected during human review; no action taken."
        )
        execution.result_summary = (
            f"[HUMAN REJECTED] Proposal '{execution.action_name}' declined.{note_suffix}"
        )
        timeline_type = "CONTAINMENT_HUMAN_REJECTED"
        audit_action = "CONTAINMENT_HUMAN_REJECTED"

    db.add(execution)
    db.add(
        IncidentTimeline(
            organization_id=organization_id,
            incident_id=incident_id,
            actor_id=actor_id,
            event_type=timeline_type,
            description=execution.result_summary,
            metadata_json={
                "execution_id": str(execution.id),
                "playbook_key": execution.playbook_key,
                "approved": payload.approved,
            },
            occurred_at=now,
        )
    )
    db.commit()
    db.refresh(execution)

    record_audit_event(
        db,
        organization_id=organization_id,
        actor_id=actor_id,
        action=audit_action,
        resource_type="incident",
        resource_id=incident_id,
        ip_address=ip_address,
        metadata={
            "execution_id": str(execution.id),
            "approved": payload.approved,
            "playbook_key": execution.playbook_key,
        },
    )

    names = _profile_name_map(db, [execution.executed_by, execution.approved_by])
    return to_execution_out(execution, names)
