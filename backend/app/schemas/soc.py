"""Pydantic schemas for organization-scoped SOC endpoints."""

from datetime import datetime
from typing import Any, Dict, List, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field


class AssetCreateRequest(BaseModel):
    """Administrator-only asset registration payload."""

    model_config = ConfigDict(extra="forbid")

    hostname: str = Field(..., min_length=1, max_length=255)
    ip_address: str = Field(..., min_length=3, max_length=64)
    os_family: str | None = None
    asset_type: Literal[
        "server", "workstation", "firewall", "container", "web_app", "cloud"
    ] = "server"
    criticality: Literal["low", "medium", "high", "critical"] = "medium"
    target_url: str | None = Field(default=None, max_length=512)
    ownership_confirmed: bool = False
    authorization_confirmed: bool = False
    authorization_notes: str | None = Field(default=None, max_length=1000)


class AssetOut(BaseModel):
    """Serialized asset response."""

    id: UUID
    organization_id: UUID
    hostname: str
    ip_address: str
    os_family: str | None
    asset_type: str
    criticality: str
    status: str
    ownership_confirmed: bool = False
    authorization_confirmed: bool = False
    authorized_at: datetime | None = None
    target_url: str | None = None
    authorization_notes: str | None = None
    is_synthetic: bool = False
    created_at: datetime


class AlertUpdateRequest(BaseModel):
    """SOC Analyst / Administrator alert triage, assignment, notes, or false-positive update."""

    model_config = ConfigDict(extra="forbid")

    status: Literal["new", "triaged", "escalated", "false_positive", "resolved"] | None = None
    assigned_to: UUID | None = None
    unassign: bool = False
    analyst_notes: str | None = Field(default=None, max_length=4000)
    is_false_positive: bool | None = None
    false_positive_reason: str | None = Field(default=None, max_length=1000)


class AlertOut(BaseModel):
    """Serialized alert response."""

    id: UUID
    organization_id: UUID
    asset_id: UUID | None = None
    event_id: UUID | None = None
    rule_id: UUID | None = None
    rule_version: int = 1
    source: str
    alert_category: str = "security_detection"
    title: str
    description: str | None
    severity: str
    status: str
    confidence_score: float = 0.75
    ml_anomaly_score: float | None
    dedup_key: str | None = None
    linked_event_ids: List[str] = Field(default_factory=list)
    assigned_to: UUID | None = None
    assigned_to_name: str | None = None
    analyst_notes: str | None = None
    is_false_positive: bool = False
    false_positive_reason: str | None = None
    is_synthetic: bool = False
    detected_at: datetime
    updated_at: datetime | None = None


class AlertLinkedEventSummary(BaseModel):
    """Compact linked security event metadata inside an alert detail view."""

    id: UUID
    timestamp: datetime
    source: str
    hostname: str | None
    source_ip: str | None
    destination_ip: str | None
    event_category: str
    severity: str
    description: str
    is_synthetic: bool


class AlertLinkedIncidentSummary(BaseModel):
    """Summary of an incident linked to an alert."""

    id: UUID
    case_number: str
    title: str
    severity: str
    status: str


class AlertDetailOut(AlertOut):
    """Extended alert view including linked security events and incidents."""

    rule_name: str | None = None
    linked_events: List[AlertLinkedEventSummary] = Field(default_factory=list)
    linked_incidents: List[AlertLinkedIncidentSummary] = Field(default_factory=list)


class AlertEscalateRequest(BaseModel):
    """Promote an alert (and optional companion alerts) to an incident case."""

    model_config = ConfigDict(extra="forbid")

    title: str | None = Field(default=None, min_length=3, max_length=255)
    summary: str | None = Field(default=None, max_length=4000)
    severity: Literal["low", "medium", "high", "critical"] | None = None
    assigned_to: UUID | None = None
    additional_alert_ids: List[UUID] = Field(default_factory=list)
    incident_id: UUID | None = None


class IncidentCreateRequest(BaseModel):
    """Create a new incident case (Administrator / SOC Analyst)."""

    model_config = ConfigDict(extra="forbid")

    case_number: str | None = Field(default=None, min_length=3, max_length=64)
    title: str = Field(..., min_length=3, max_length=255)
    summary: str | None = Field(default=None, max_length=4000)
    severity: Literal["low", "medium", "high", "critical"] = "high"
    category: str | None = Field(default=None, max_length=120)
    affected_asset: str | None = Field(default=None, max_length=255)
    detection_source: str | None = Field(default=None, max_length=120)
    investigation_notes: str | None = Field(default=None, max_length=4000)
    tags: List[str] = Field(default_factory=list, max_length=20)
    assigned_to: UUID | None = None
    alert_ids: List[UUID] = Field(default_factory=list)
    evidence_refs: List[Dict[str, Any]] = Field(default_factory=list)
    is_synthetic: bool = False


class IncidentUpdateRequest(BaseModel):
    """Update incident lifecycle stage, assignment, resolution, or PIR."""

    model_config = ConfigDict(extra="forbid")

    status: (
        Literal[
            "new",
            "triaged",
            "investigating",
            "containment_proposed",
            "resolved",
            "closed",
        ]
        | None
    ) = None
    severity: Literal["low", "medium", "high", "critical"] | None = None
    summary: str | None = None
    assigned_to: UUID | None = None
    unassign: bool = False
    resolution_summary: str | None = Field(default=None, max_length=4000)
    post_incident_review: str | None = Field(default=None, max_length=6000)
    root_cause: str | None = Field(default=None, max_length=4000)
    lessons_learned: str | None = Field(default=None, max_length=4000)


class IncidentOut(BaseModel):
    """Serialized incident response."""

    id: UUID
    organization_id: UUID
    case_number: str
    title: str
    summary: str | None
    severity: str
    status: str
    assigned_to: UUID | None = None
    assigned_to_name: str | None = None
    created_by: UUID | None = None
    source_alert_id: UUID | None = None
    correlation_rule_id: UUID | None = None
    linked_alerts_count: int = 0
    is_synthetic: bool = False
    resolved_at: datetime | None = None
    closed_at: datetime | None = None
    created_at: datetime
    updated_at: datetime


class IncidentTimelineEntryOut(BaseModel):
    """Chronological timeline entry on an incident investigation."""

    id: UUID
    incident_id: UUID
    actor_id: UUID | None
    actor_name: str | None = None
    event_type: str
    description: str
    metadata: Dict[str, Any]
    occurred_at: datetime


class InvestigationNoteCreateRequest(BaseModel):
    """Create a SOC investigation note."""

    model_config = ConfigDict(extra="forbid")

    content: str = Field(..., min_length=1, max_length=4000)
    is_pinned: bool = False


class InvestigationNoteOut(BaseModel):
    """Serialized investigation note."""

    id: UUID
    incident_id: UUID
    author_id: UUID | None
    author_name: str | None = None
    content: str
    is_pinned: bool
    created_at: datetime
    updated_at: datetime


class IncidentAlertLinkRequest(BaseModel):
    """Link one or more organization alerts to an incident."""

    model_config = ConfigDict(extra="forbid")

    alert_ids: List[UUID] = Field(..., min_length=1, max_length=50)


class IncidentEvidenceCreateRequest(BaseModel):
    """Attach a forensic evidence reference or hash to an incident."""

    model_config = ConfigDict(extra="forbid")

    title: str = Field(..., min_length=2, max_length=255)
    artifact_type: Literal[
        "pcap", "memory_dump", "disk_image", "log_bundle", "zap_report", "event_ref", "other"
    ] = "log_bundle"
    reference: str = Field(..., min_length=2, max_length=512)
    sha256_hash: str | None = Field(default=None, min_length=16, max_length=128)
    notes: str | None = Field(default=None, max_length=2000)


class PlaybookStepOut(BaseModel):
    """Single step inside a defensive playbook."""

    step_number: int
    title: str
    action_type: str
    description: str
    requires_approval: bool = True


class ResponsePlaybookOut(BaseModel):
    """Serialized defensive response playbook."""

    id: UUID
    organization_id: UUID
    playbook_key: str
    name: str
    category: str
    description: str
    steps: List[Dict[str, Any]]
    is_enabled: bool
    created_at: datetime
    updated_at: datetime


class PlaybookExecuteRequest(BaseModel):
    """Execute a defensive playbook (simulated by default; real action requires human approval)."""

    model_config = ConfigDict(extra="forbid")

    target: str | None = Field(default=None, max_length=255)
    execution_mode: Literal["simulated", "request_approval"] = "simulated"
    notes: str | None = Field(default=None, max_length=1000)


class ContainmentApprovalRequest(BaseModel):
    """Explicit human approval or rejection for a pending containment recommendation."""

    model_config = ConfigDict(extra="forbid")

    approved: bool
    approval_notes: str | None = Field(default=None, max_length=1000)


class PlaybookExecutionOut(BaseModel):
    """Serialized playbook or simulated containment execution entry."""

    id: UUID
    incident_id: UUID
    playbook_key: str
    action_name: str
    target: str | None
    execution_mode: str
    status: str
    requires_human_approval: bool
    approved_by: UUID | None
    approved_by_name: str | None = None
    approved_at: datetime | None
    executed_by: UUID | None
    executed_by_name: str | None = None
    result_summary: str
    safety_notice: str
    created_at: datetime


class IncidentDetailOut(IncidentOut):
    """Complete investigation workspace payload for a single incident."""

    resolution_summary: str | None = None
    post_incident_review: str | None = None
    root_cause: str | None = None
    lessons_learned: str | None = None
    evidence_refs: List[Dict[str, Any]] = Field(default_factory=list)
    allowed_transitions: List[str] = Field(default_factory=list)
    linked_alerts: List[AlertOut] = Field(default_factory=list)
    timeline: List[IncidentTimelineEntryOut] = Field(default_factory=list)
    notes: List[InvestigationNoteOut] = Field(default_factory=list)
    playbook_executions: List[PlaybookExecutionOut] = Field(default_factory=list)
    audit_history: List["AuditLogOut"] = Field(default_factory=list)


class IncidentMetricsOut(BaseModel):
    """Organization incident lifecycle counts for charts & summary cards."""

    total: int
    by_status: Dict[str, int]
    by_severity: Dict[str, int]
    simulated_containments_count: int
    pending_approvals_count: int


class IntegrationUpdateRequest(BaseModel):
    """Administrator-only connector configuration update."""

    model_config = ConfigDict(extra="forbid")

    endpoint_url: str | None = None
    is_enabled: bool = False
    config: Dict[str, Any] = Field(default_factory=dict)


class IntegrationOut(BaseModel):
    """Serialized integration configuration."""

    id: UUID
    organization_id: UUID
    provider: str
    endpoint_url: str | None
    is_enabled: bool
    config: Dict[str, Any]
    updated_at: datetime


class AuditLogOut(BaseModel):
    """Serialized immutable audit log record."""

    id: UUID
    organization_id: UUID
    actor_id: UUID | None
    action: str
    resource_type: str
    resource_id: UUID | None
    outcome: str
    metadata: Dict[str, Any]
    created_at: datetime


class AgentCreateRequest(BaseModel):
    """Administrator-only security agent registration payload."""

    model_config = ConfigDict(extra="forbid")

    agent_name: str = Field(..., min_length=2, max_length=255)
    agent_type: Literal["wazuh", "snort", "custom"]
    external_agent_id: str = Field(..., min_length=2, max_length=120)
    asset_id: UUID | None = None
    version: str | None = None
    status: Literal["online", "warning", "offline", "isolated"] = "online"


class AgentOut(BaseModel):
    """Serialized security sensor agent response."""

    id: UUID
    organization_id: UUID
    asset_id: UUID | None
    agent_name: str
    agent_type: str
    external_agent_id: str
    version: str | None
    status: str
    last_heartbeat_at: datetime | None
    created_at: datetime


class NotificationOut(BaseModel):
    """Serialized organization notification record."""

    id: UUID
    organization_id: UUID
    recipient_id: UUID | None
    title: str
    message: str
    severity: str
    link_path: str | None
    is_read: bool
    read_at: datetime | None
    created_at: datetime


IncidentDetailOut.model_rebuild()
