"""Correlation rule management, engine evaluation, and defensive playbooks API."""

from typing import List
from uuid import UUID

from fastapi import APIRouter, Depends, Request, status
from sqlalchemy.orm import Session

from app.api.deps import OrgContext, get_org_context, require_roles
from app.db.session import require_db
from app.schemas.correlation import (
    CorrelationEvaluateRequest,
    CorrelationEvaluateResponse,
    CorrelationRuleCreateRequest,
    CorrelationRuleOut,
    CorrelationRuleUpdateRequest,
)
from app.schemas.soc import ResponsePlaybookOut
from app.services.correlation_service import (
    create_correlation_rule,
    ensure_default_correlation_rules,
    run_correlation_engine,
    to_rule_out,
    update_correlation_rule,
)
from app.services.playbook_service import ensure_default_playbooks, to_playbook_out

router = APIRouter(tags=["Correlation & Playbooks"])


@router.get(
    "/correlation/rules",
    response_model=List[CorrelationRuleOut],
    summary="List organization security event correlation rules",
)
def list_correlation_rules(
    ctx: OrgContext = Depends(get_org_context),
    db: Session = Depends(require_db),
) -> List[CorrelationRuleOut]:
    """List configurable correlation rules (seeds baseline 5 rules on first visit)."""
    rows = ensure_default_correlation_rules(db, ctx.organization.id)
    return [to_rule_out(row) for row in rows]


@router.post(
    "/correlation/rules",
    response_model=CorrelationRuleOut,
    status_code=status.HTTP_201_CREATED,
    summary="Create a configurable correlation rule",
)
def create_rule_endpoint(
    request: Request,
    payload: CorrelationRuleCreateRequest,
    ctx: OrgContext = Depends(require_roles("administrator", "soc_analyst")),
    db: Session = Depends(require_db),
) -> CorrelationRuleOut:
    """Create a new correlation rule with threshold, window, cooldown, and severity."""
    return create_correlation_rule(
        db,
        organization_id=ctx.organization.id,
        actor_id=ctx.user_id,
        payload=payload,
        ip_address=request.client.host if request.client else None,
    )


@router.patch(
    "/correlation/rules/{rule_id}",
    response_model=CorrelationRuleOut,
    summary="Update a correlation rule (increments version)",
)
def update_rule_endpoint(
    rule_id: UUID,
    request: Request,
    payload: CorrelationRuleUpdateRequest,
    ctx: OrgContext = Depends(require_roles("administrator", "soc_analyst")),
    db: Session = Depends(require_db),
) -> CorrelationRuleOut:
    """Update thresholds, windows, cooldowns, enablement, or auto-incident behavior."""
    return update_correlation_rule(
        db,
        organization_id=ctx.organization.id,
        rule_id=rule_id,
        actor_id=ctx.user_id,
        payload=payload,
        ip_address=request.client.host if request.client else None,
    )


@router.post(
    "/correlation/evaluate",
    response_model=CorrelationEvaluateResponse,
    summary="Evaluate correlation rules across security events",
)
def evaluate_correlation_rules(
    payload: CorrelationEvaluateRequest = CorrelationEvaluateRequest(),
    ctx: OrgContext = Depends(require_roles("administrator", "soc_analyst")),
    db: Session = Depends(require_db),
) -> CorrelationEvaluateResponse:
    """Run rule-based correlation against live, imported, or synthetic events."""
    return run_correlation_engine(
        db,
        organization_id=ctx.organization.id,
        dataset_mode=payload.dataset_mode,
        rule_ids=payload.rule_ids,
        lookback_hours=payload.lookback_hours,
        actor_id=ctx.user_id,
        record_audit=True,
    )


@router.get(
    "/playbooks",
    response_model=List[ResponsePlaybookOut],
    summary="List defensive SOC response playbooks",
)
def list_response_playbooks(
    ctx: OrgContext = Depends(get_org_context),
    db: Session = Depends(require_db),
) -> List[ResponsePlaybookOut]:
    """Return defensive playbooks (simulated containment by default)."""
    rows = ensure_default_playbooks(db, ctx.organization.id)
    return [to_playbook_out(row) for row in rows]
