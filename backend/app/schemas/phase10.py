"""Pydantic schemas for Phase 10: AI Assistant, n8n Automation & Report Center."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Dict, List, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field


# ==============================================================================
# AI Security Assistant
# ==============================================================================
class AiStatusOut(BaseModel):
    provider: Literal["gemini", "rule_based"]
    gemini_configured: bool
    model_name: str
    fallback_mode: bool
    redaction_enabled: bool = True
    prompt_injection_guard: bool = True
    autonomous_execution_disabled: bool = True
    capabilities: List[str] = Field(default_factory=list)


class AiChatRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    message: str = Field(..., min_length=2, max_length=4000)
    include_org_context: bool = True
    dataset_mode: Literal["live", "demo"] = "live"


class AiMessageOut(BaseModel):
    id: UUID
    organization_id: UUID
    user_id: UUID | None
    role: Literal["user", "assistant"]
    content: str
    provider: Literal["gemini", "rule_based"]
    model_name: str | None = None
    redactions_applied: int = 0
    prompt_injection_flagged: bool = False
    context_summary: Dict[str, Any] = Field(default_factory=dict)
    is_synthetic: bool = False
    created_at: datetime


class AiChatResponseOut(BaseModel):
    user_message: AiMessageOut
    assistant_message: AiMessageOut
    disclaimer: str


# ==============================================================================
# n8n Automation & Notification Channels
# ==============================================================================
class WorkflowOut(BaseModel):
    id: UUID
    organization_id: UUID
    name: str
    n8n_workflow_id: str | None = None
    trigger_event: str
    is_enabled: bool
    config: Dict[str, Any] = Field(default_factory=dict)
    last_run_at: datetime | None = None
    created_at: datetime
    updated_at: datetime


class WorkflowToggleRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    is_enabled: bool


class WorkflowTemplateOut(BaseModel):
    template_id: str
    filename: str
    name: str
    trigger_event: str
    channels: List[str]
    description: str
    workflow_json: Dict[str, Any]


class AutomationChannelStatusOut(BaseModel):
    n8n_webhook_configured: bool
    webhook_secret_configured: bool
    smtp_configured: bool
    whatsapp_configured: bool
    in_app_enabled: bool = True


class AutomationTriggerRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    event_type: Literal[
        "critical_alert",
        "high_risk_incident",
        "daily_summary",
        "weekly_report",
        "evidence_mismatch",
        "whatsapp_alert",
    ]
    title: str = Field(..., min_length=2, max_length=255)
    summary: str = Field(..., min_length=2, max_length=2000)
    severity: Literal["info", "low", "medium", "high", "critical"] = "high"
    channels: List[Literal["n8n_webhook", "smtp", "whatsapp", "in_app"]] = Field(
        default_factory=lambda: ["in_app", "n8n_webhook"]
    )
    idempotency_key: str | None = Field(default=None, max_length=255)
    recipient_email: str | None = Field(default=None, max_length=255)
    recipient_phone: str | None = Field(default=None, max_length=64)
    metadata: Dict[str, Any] = Field(default_factory=dict)
    dataset_mode: Literal["live", "demo"] = "live"


class AutomationExecutionOut(BaseModel):
    id: UUID
    organization_id: UUID
    workflow_id: UUID | None = None
    workflow_name: str
    event_type: str
    idempotency_key: str
    channel: str
    status: str
    signature_verified: bool
    retry_count: int
    http_status: int | None = None
    payload_summary: Dict[str, Any] = Field(default_factory=dict)
    error_message: str | None = None
    is_synthetic: bool = False
    delivered_at: datetime | None = None
    created_at: datetime


class AutomationWebhookCallbackRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    organization_id: UUID
    execution_id: UUID | None = None
    idempotency_key: str = Field(..., min_length=3, max_length=255)
    workflow_name: str = Field(..., min_length=2, max_length=255)
    event_type: str = Field(..., min_length=2, max_length=120)
    channel: Literal["n8n_webhook", "smtp", "whatsapp", "in_app"] = "n8n_webhook"
    status: Literal["delivered", "failed", "retrying", "skipped"] = "delivered"
    http_status: int | None = 200
    error_message: str | None = Field(default=None, max_length=1000)
    payload_summary: Dict[str, Any] = Field(default_factory=dict)


# ==============================================================================
# Report Generation Center
# ==============================================================================
ReportTypeLiteral = Literal[
    "daily_security",
    "weekly_security",
    "incident_response",
    "forensic_investigation",
    "vulnerability_assessment",
    "ml_evaluation",
    "executive_posture",
]


class ReportGenerateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    report_type: ReportTypeLiteral
    format: Literal["pdf", "csv"] = "pdf"
    title: str | None = Field(default=None, max_length=255)
    dataset_mode: Literal["live", "demo"] = "live"
    incident_id: UUID | None = None
    forensic_case_id: UUID | None = None


class ReportRecordOut(BaseModel):
    id: UUID
    organization_id: UUID
    report_code: str | None = None
    title: str
    report_type: str
    format: str
    status: str
    is_synthetic: bool
    storage_bucket: str
    storage_path: str
    generated_by: UUID | None = None
    summary_json: Dict[str, Any] = Field(default_factory=dict)
    signed_url: str | None = None
    expires_in_seconds: int | None = None
    created_at: datetime


class ReportPreviewOut(BaseModel):
    report: ReportRecordOut
    sections: List[Dict[str, Any]]
