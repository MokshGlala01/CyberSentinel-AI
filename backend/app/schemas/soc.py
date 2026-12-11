"""Pydantic schemas for organization-scoped SOC endpoints."""

from datetime import datetime
from typing import Any, Dict, Literal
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
    created_at: datetime


class AlertUpdateRequest(BaseModel):
    """SOC Analyst / Administrator alert triage update."""

    model_config = ConfigDict(extra="forbid")

    status: Literal["new", "triaged", "escalated", "false_positive", "resolved"]


class AlertOut(BaseModel):
    """Serialized alert response."""

    id: UUID
    organization_id: UUID
    source: str
    title: str
    description: str | None
    severity: str
    status: str
    ml_anomaly_score: float | None
    detected_at: datetime


class IncidentCreateRequest(BaseModel):
    """Create a new incident case (Administrator / SOC Analyst)."""

    model_config = ConfigDict(extra="forbid")

    case_number: str = Field(..., min_length=3, max_length=64)
    title: str = Field(..., min_length=3, max_length=255)
    summary: str | None = None
    severity: Literal["low", "medium", "high", "critical"] = "high"


class IncidentUpdateRequest(BaseModel):
    """Update incident workflow status."""

    model_config = ConfigDict(extra="forbid")

    status: Literal["open", "investigating", "contained", "eradicated", "closed"]
    summary: str | None = None


class IncidentOut(BaseModel):
    """Serialized incident response."""

    id: UUID
    organization_id: UUID
    case_number: str
    title: str
    summary: str | None
    severity: str
    status: str
    created_at: datetime
    updated_at: datetime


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
