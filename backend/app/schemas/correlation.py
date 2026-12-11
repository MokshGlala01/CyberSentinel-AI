"""Pydantic schemas for correlation rules, rule versioning, and engine evaluation."""

from datetime import datetime
from typing import Any, Dict, List, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field

RuleTypeLiteral = Literal[
    "failed_auth",
    "repeated_source",
    "file_integrity",
    "high_severity_sensor",
    "endpoint_suspicious",
]

SeverityLiteral = Literal["info", "low", "medium", "high", "critical"]
IncidentSeverityLiteral = Literal["low", "medium", "high", "critical"]


class CorrelationRuleCreateRequest(BaseModel):
    """Create a configurable security event correlation rule."""

    model_config = ConfigDict(extra="forbid")

    name: str = Field(..., min_length=3, max_length=255)
    description: str | None = Field(default=None, max_length=2000)
    rule_type: RuleTypeLiteral
    threshold: int = Field(default=3, ge=1, le=500)
    time_window_seconds: int = Field(default=300, ge=10, le=86400)
    cooldown_seconds: int = Field(default=300, ge=0, le=86400)
    severity: SeverityLiteral = "high"
    mitre_technique: str | None = Field(default=None, max_length=64)
    is_enabled: bool = True
    auto_create_incident: bool = False
    incident_severity: IncidentSeverityLiteral | None = "high"
    playbook_key: str | None = Field(default=None, max_length=64)
    rule_query: Dict[str, Any] = Field(default_factory=dict)


class CorrelationRuleUpdateRequest(BaseModel):
    """Update a correlation rule (automatically increments rule version)."""

    model_config = ConfigDict(extra="forbid")

    name: str | None = Field(default=None, min_length=3, max_length=255)
    description: str | None = Field(default=None, max_length=2000)
    rule_type: RuleTypeLiteral | None = None
    threshold: int | None = Field(default=None, ge=1, le=500)
    time_window_seconds: int | None = Field(default=None, ge=10, le=86400)
    cooldown_seconds: int | None = Field(default=None, ge=0, le=86400)
    severity: SeverityLiteral | None = None
    mitre_technique: str | None = Field(default=None, max_length=64)
    is_enabled: bool | None = None
    auto_create_incident: bool | None = None
    incident_severity: IncidentSeverityLiteral | None = None
    playbook_key: str | None = Field(default=None, max_length=64)
    rule_query: Dict[str, Any] | None = None


class CorrelationRuleOut(BaseModel):
    """Serialized correlation rule configuration."""

    id: UUID
    organization_id: UUID
    name: str
    description: str | None
    rule_type: str
    threshold: int
    time_window_seconds: int
    cooldown_seconds: int
    severity: str
    mitre_technique: str | None
    version: int
    is_enabled: bool
    auto_create_incident: bool
    incident_severity: str | None
    playbook_key: str | None
    rule_query: Dict[str, Any]
    last_triggered_at: datetime | None
    created_at: datetime
    updated_at: datetime


class CorrelationEvaluateRequest(BaseModel):
    """Trigger rule-based correlation across stored security events."""

    model_config = ConfigDict(extra="forbid")

    dataset_mode: Literal["live", "imported", "synthetic"] = "synthetic"
    rule_ids: List[UUID] | None = None
    lookback_hours: int | None = Field(default=None, ge=1, le=87600)


class CorrelationMatchDetail(BaseModel):
    """Summary of one rule match outcome during evaluation."""

    rule_id: UUID
    rule_name: str
    rule_type: str
    rule_version: int
    entity_key: str
    matched_event_count: int
    action: Literal["alert_created", "deduplicated", "cooldown_suppressed"]
    alert_id: UUID
    incident_id: UUID | None = None
    incident_case_number: str | None = None


class CorrelationEvaluateResponse(BaseModel):
    """Result summary of a correlation engine pass."""

    organization_id: UUID
    dataset_mode: Literal["live", "imported", "synthetic"]
    evaluated_events: int
    evaluated_rules: int
    alerts_created: int
    alerts_deduplicated: int
    cooldown_suppressed: int
    incidents_auto_created: int
    matches: List[CorrelationMatchDetail]
