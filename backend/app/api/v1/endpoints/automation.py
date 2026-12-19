"""REST endpoints for Phase 10 n8n SOAR Automation & Delivery Logs."""

from __future__ import annotations

import json
from typing import List
from uuid import UUID

from fastapi import APIRouter, Depends, Header, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import OrgContext, get_org_context, require_roles
from app.core.config import Settings, get_settings
from app.db.session import require_db
from app.models.soc import AutomationExecution, AutomationWorkflow
from app.schemas.phase10 import (
    AutomationChannelStatusOut,
    AutomationExecutionOut,
    AutomationTriggerRequest,
    AutomationWebhookCallbackRequest,
    WorkflowOut,
    WorkflowTemplateOut,
    WorkflowToggleRequest,
)
from app.services.audit_service import record_audit_event
from app.services.automation_service import (
    AutomationService,
    _to_execution_out,
    _to_workflow_out,
    ensure_default_workflows,
    get_channel_status,
    list_workflow_templates,
)

router = APIRouter(prefix="/automation", tags=["n8n Automation & SOAR"])


@router.get("/channels/status", response_model=AutomationChannelStatusOut)
def channel_status(
    _ctx: OrgContext = Depends(get_org_context),
    settings: Settings = Depends(get_settings),
) -> AutomationChannelStatusOut:
    """Report server-side readiness of n8n, HMAC secret, SMTP, and WhatsApp channels."""
    return get_channel_status(settings)


@router.get("/templates", response_model=List[WorkflowTemplateOut])
def get_templates(
    _ctx: OrgContext = Depends(get_org_context),
) -> List[WorkflowTemplateOut]:
    """List the 6 importable n8n workflow JSON templates."""
    return list_workflow_templates()


@router.get("/workflows", response_model=List[WorkflowOut])
def list_workflows(
    ctx: OrgContext = Depends(get_org_context),
    db: Session = Depends(require_db),
) -> List[WorkflowOut]:
    """List organization automation workflows (auto-seeding the 6 defaults)."""
    return ensure_default_workflows(db, organization_id=ctx.organization.id, actor_id=ctx.user_id)


@router.patch("/workflows/{workflow_id}", response_model=WorkflowOut)
def toggle_workflow(
    workflow_id: UUID,
    request: Request,
    payload: WorkflowToggleRequest,
    ctx: OrgContext = Depends(require_roles("administrator")),
    db: Session = Depends(require_db),
) -> WorkflowOut:
    """Enable or disable an automation workflow (Administrator only)."""
    wf = db.scalar(
        select(AutomationWorkflow).where(
            AutomationWorkflow.id == workflow_id,
            AutomationWorkflow.organization_id == ctx.organization.id,
        )
    )
    if wf is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Workflow not found in active organization.",
        )
    wf.is_enabled = payload.is_enabled
    db.add(wf)
    db.commit()
    db.refresh(wf)
    record_audit_event(
        db,
        organization_id=ctx.organization.id,
        actor_id=ctx.user_id,
        action="AUTOMATION_WORKFLOW_TOGGLED",
        resource_type="automation_workflow",
        resource_id=wf.id,
        ip_address=request.client.host if request.client else None,
        metadata={"is_enabled": wf.is_enabled},
    )
    return _to_workflow_out(wf)


@router.get("/executions", response_model=List[AutomationExecutionOut])
def list_executions(
    ctx: OrgContext = Depends(get_org_context),
    db: Session = Depends(require_db),
) -> List[AutomationExecutionOut]:
    """List recent automation webhook execution and notification delivery records."""
    rows = db.scalars(
        select(AutomationExecution)
        .where(AutomationExecution.organization_id == ctx.organization.id)
        .order_by(AutomationExecution.created_at.desc())
        .limit(100)
    ).all()
    return [_to_execution_out(r) for r in rows]


@router.post(
    "/trigger",
    response_model=List[AutomationExecutionOut],
    status_code=status.HTTP_201_CREATED,
)
def trigger_workflow(
    request: Request,
    payload: AutomationTriggerRequest,
    ctx: OrgContext = Depends(require_roles("administrator", "soc_analyst")),
    db: Session = Depends(require_db),
    settings: Settings = Depends(get_settings),
) -> List[AutomationExecutionOut]:
    """Dispatch an authenticated n8n webhook + notification channels with idempotency."""
    return AutomationService().trigger(
        db,
        settings,
        organization_id=ctx.organization.id,
        actor_id=ctx.user_id,
        payload=payload,
        ip_address=request.client.host if request.client else None,
    )


@router.post("/webhook/callback", response_model=AutomationExecutionOut)
async def n8n_webhook_callback(
    request: Request,
    x_cybersentinel_signature: str | None = Header(default=None, alias="X-CyberSentinel-Signature"),
    db: Session = Depends(require_db),
    settings: Settings = Depends(get_settings),
) -> AutomationExecutionOut:
    """Receive HMAC-SHA256 verified execution/delivery callbacks from n8n."""
    raw_body = await request.body()
    try:
        parsed_dict = json.loads(raw_body.decode("utf-8"))
        payload = AutomationWebhookCallbackRequest.model_validate(parsed_dict)
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=f"Invalid webhook callback payload: {exc}",
        ) from exc

    return AutomationService().handle_signed_callback(
        db,
        settings,
        raw_body=raw_body,
        signature_header=x_cybersentinel_signature,
        payload=payload,
    )
