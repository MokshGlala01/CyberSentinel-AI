"""REST endpoints for the Phase 10 AI Cybersecurity Assistant."""

from __future__ import annotations

from typing import List

from fastapi import APIRouter, Depends, Request, status
from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from app.api.deps import OrgContext, get_org_context
from app.core.config import Settings, get_settings
from app.db.session import require_db
from app.models.soc import AiMessage
from app.schemas.phase10 import (
    AiChatRequest,
    AiChatResponseOut,
    AiMessageOut,
    AiStatusOut,
)
from app.services.ai_assistant_service import (
    AI_DISCLAIMER,
    AiAssistantService,
    _to_ai_message_out,
    get_ai_status,
)
from app.services.audit_service import record_audit_event

router = APIRouter(prefix="/ai", tags=["AI Cybersecurity Assistant"])


@router.get("/status", response_model=AiStatusOut)
def ai_status(
    _ctx: OrgContext = Depends(get_org_context),
    settings: Settings = Depends(get_settings),
) -> AiStatusOut:
    """Report server-side Gemini readiness, guardrails, and supported capabilities."""
    return get_ai_status(settings)


@router.get("/messages", response_model=List[AiMessageOut])
def list_ai_messages(
    ctx: OrgContext = Depends(get_org_context),
    db: Session = Depends(require_db),
) -> List[AiMessageOut]:
    """List caller's conversation history inside their active organization."""
    rows = db.scalars(
        select(AiMessage)
        .where(
            AiMessage.organization_id == ctx.organization.id,
            AiMessage.user_id == ctx.user_id,
        )
        .order_by(AiMessage.created_at.asc())
        .limit(100)
    ).all()
    return [_to_ai_message_out(r) for r in rows]


@router.post("/chat", response_model=AiChatResponseOut, status_code=status.HTTP_201_CREATED)
def chat_with_assistant(
    request: Request,
    payload: AiChatRequest,
    ctx: OrgContext = Depends(get_org_context),
    db: Session = Depends(require_db),
    settings: Settings = Depends(get_settings),
) -> AiChatResponseOut:
    """Send a defensive SOC question with automatic redaction and rule-based fallback."""
    user_msg, assistant_msg = AiAssistantService().chat(
        db,
        settings,
        organization_id=ctx.organization.id,
        user_id=ctx.user_id,
        message=payload.message,
        include_org_context=payload.include_org_context,
        dataset_mode=payload.dataset_mode,
        ip_address=request.client.host if request.client else None,
    )
    return AiChatResponseOut(
        user_message=user_msg,
        assistant_message=assistant_msg,
        disclaimer=AI_DISCLAIMER,
    )


@router.delete("/messages")
def clear_ai_messages(
    request: Request,
    ctx: OrgContext = Depends(get_org_context),
    db: Session = Depends(require_db),
) -> dict:
    """Clear caller's conversation thread inside their active organization."""
    res = db.execute(
        delete(AiMessage).where(
            AiMessage.organization_id == ctx.organization.id,
            AiMessage.user_id == ctx.user_id,
        )
    )
    db.commit()
    record_audit_event(
        db,
        organization_id=ctx.organization.id,
        actor_id=ctx.user_id,
        action="AI_CONVERSATION_CLEARED",
        resource_type="ai_message",
        ip_address=request.client.host if request.client else None,
        metadata={"deleted_count": int(res.rowcount or 0)},
    )
    return {"deleted": int(res.rowcount or 0)}
