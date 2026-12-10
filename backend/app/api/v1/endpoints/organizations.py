"""Organization membership and Administrator RBAC management endpoints."""

from typing import List
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import OrgContext, get_org_context, require_roles
from app.db.session import require_db
from app.models.organization import OrganizationMember, Profile
from app.schemas.auth import MemberAddRequest, MemberOut, MemberRoleUpdateRequest
from app.services.audit_service import record_audit_event

router = APIRouter(prefix="/organizations", tags=["Organizations"])


@router.get("/members", response_model=List[MemberOut])
def list_organization_members(
    ctx: OrgContext = Depends(get_org_context),
    db: Session = Depends(require_db),
) -> List[MemberOut]:
    """List members belonging strictly to the caller's active organization."""
    rows = db.execute(
        select(OrganizationMember, Profile)
        .join(Profile, OrganizationMember.user_id == Profile.id)
        .where(OrganizationMember.organization_id == ctx.organization.id)
        .order_by(OrganizationMember.joined_at.asc())
    ).all()
    return [
        MemberOut(
            membership_id=member.id,
            user_id=profile.id,
            email=profile.email,
            full_name=profile.full_name,
            role=member.role,  # type: ignore[arg-type]
            joined_at=member.joined_at,
        )
        for member, profile in rows
    ]


@router.post(
    "/members",
    response_model=MemberOut,
    status_code=status.HTTP_201_CREATED,
)
def add_organization_member(
    request: Request,
    payload: MemberAddRequest,
    ctx: OrgContext = Depends(require_roles("administrator")),
    db: Session = Depends(require_db),
) -> MemberOut:
    """Administrator-only endpoint to add an operator to the active organization."""
    profile = db.scalar(select(Profile).where(Profile.email == payload.email.strip()))
    if profile is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Operator profile not found. User must register first.",
        )

    existing = db.scalar(
        select(OrganizationMember).where(
            OrganizationMember.organization_id == ctx.organization.id,
            OrganizationMember.user_id == profile.id,
        )
    )
    if existing is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="User is already a member of this organization.",
        )

    member = OrganizationMember(
        organization_id=ctx.organization.id,
        user_id=profile.id,
        role=payload.role,
        invited_by=ctx.user_id,
    )
    db.add(member)
    db.commit()
    db.refresh(member)

    record_audit_event(
        db,
        organization_id=ctx.organization.id,
        actor_id=ctx.user_id,
        action="MEMBER_ADDED",
        resource_type="organization_member",
        resource_id=member.id,
        ip_address=request.client.host if request.client else None,
        metadata={"target_email": profile.email, "assigned_role": payload.role},
    )

    return MemberOut(
        membership_id=member.id,
        user_id=profile.id,
        email=profile.email,
        full_name=profile.full_name,
        role=member.role,  # type: ignore[arg-type]
        joined_at=member.joined_at,
    )


@router.patch("/members/{membership_id}/role", response_model=MemberOut)
def update_member_role(
    membership_id: UUID,
    request: Request,
    payload: MemberRoleUpdateRequest,
    ctx: OrgContext = Depends(require_roles("administrator")),
    db: Session = Depends(require_db),
) -> MemberOut:
    """Administrator-only role update strictly isolated to the active organization."""
    member = db.scalar(
        select(OrganizationMember).where(
            OrganizationMember.id == membership_id,
            OrganizationMember.organization_id == ctx.organization.id,
        )
    )
    if member is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Organization membership not found.",
        )

    if member.user_id == ctx.user_id and payload.role != "administrator":
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Administrators cannot demote themselves.",
        )

    previous_role = member.role
    member.role = payload.role
    db.add(member)
    db.commit()
    db.refresh(member)

    profile = db.get(Profile, member.user_id)
    record_audit_event(
        db,
        organization_id=ctx.organization.id,
        actor_id=ctx.user_id,
        action="MEMBER_ROLE_UPDATED",
        resource_type="organization_member",
        resource_id=member.id,
        ip_address=request.client.host if request.client else None,
        metadata={"previous_role": previous_role, "new_role": payload.role},
    )

    return MemberOut(
        membership_id=member.id,
        user_id=member.user_id,
        email=profile.email if profile else "",
        full_name=profile.full_name if profile else None,
        role=member.role,  # type: ignore[arg-type]
        joined_at=member.joined_at,
    )
