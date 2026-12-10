"""Authentication, profile management, and session verification endpoints."""

from typing import List
from uuid import UUID

from fastapi import APIRouter, Depends, Header, HTTPException, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import get_current_claims, get_or_sync_profile
from app.core.security import AuthenticatedClaims
from app.db.session import require_db
from app.models.organization import Organization, OrganizationMember
from app.schemas.auth import (
    CurrentUserResponse,
    OrganizationMembershipOut,
    ProfileUpdateRequest,
    RoleType,
)
from app.services.audit_service import record_audit_event

router = APIRouter(prefix="/auth", tags=["Authentication"])


def _load_memberships(db: Session, user_id: UUID) -> List[OrganizationMembershipOut]:
    rows = db.execute(
        select(OrganizationMember, Organization)
        .join(Organization, OrganizationMember.organization_id == Organization.id)
        .where(OrganizationMember.user_id == user_id)
        .order_by(OrganizationMember.joined_at.asc())
    ).all()
    return [
        OrganizationMembershipOut(
            organization_id=org.id,
            organization_name=org.name,
            organization_slug=org.slug,
            role=member.role,  # type: ignore[arg-type]
        )
        for member, org in rows
    ]


@router.get("/me", response_model=CurrentUserResponse)
def get_current_user_profile(
    claims: AuthenticatedClaims = Depends(get_current_claims),
    db: Session = Depends(require_db),
    x_organization_id: UUID | None = Header(default=None, alias="X-Organization-Id"),
) -> CurrentUserResponse:
    """Return authenticated operator profile, memberships, and active role."""
    profile = get_or_sync_profile(db, claims)
    memberships = _load_memberships(db, claims.user_id)

    active_org_id = x_organization_id or profile.default_organization_id
    active_role: RoleType | None = None

    if active_org_id is not None:
        matched = next(
            (m for m in memberships if m.organization_id == active_org_id),
            None,
        )
        if matched is None and x_organization_id is not None:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Access denied for the requested organization.",
            )
        if matched is not None:
            active_role = matched.role
    elif memberships:
        active_org_id = memberships[0].organization_id
        active_role = memberships[0].role

    return CurrentUserResponse(
        user_id=profile.id,
        email=profile.email,
        full_name=profile.full_name,
        default_organization_id=profile.default_organization_id,
        active_organization_id=active_org_id,
        active_role=active_role,
        memberships=memberships,
    )


@router.patch("/profile", response_model=CurrentUserResponse)
def update_own_profile(
    payload: ProfileUpdateRequest,
    claims: AuthenticatedClaims = Depends(get_current_claims),
    db: Session = Depends(require_db),
) -> CurrentUserResponse:
    """Update the authenticated user's non-privileged profile attributes."""
    profile = get_or_sync_profile(db, claims)
    memberships = _load_memberships(db, claims.user_id)

    if payload.full_name is not None:
        profile.full_name = payload.full_name.strip()

    if payload.default_organization_id is not None:
        is_member = any(
            m.organization_id == payload.default_organization_id for m in memberships
        )
        if not is_member:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Cannot set default organization without membership.",
            )
        profile.default_organization_id = payload.default_organization_id

    db.add(profile)
    db.commit()
    db.refresh(profile)

    active_org_id = profile.default_organization_id or (
        memberships[0].organization_id if memberships else None
    )
    active_role = next(
        (m.role for m in memberships if m.organization_id == active_org_id),
        None,
    )

    if active_org_id is not None:
        record_audit_event(
            db,
            organization_id=active_org_id,
            actor_id=claims.user_id,
            action="PROFILE_UPDATED",
            resource_type="profile",
            resource_id=profile.id,
        )

    return CurrentUserResponse(
        user_id=profile.id,
        email=profile.email,
        full_name=profile.full_name,
        default_organization_id=profile.default_organization_id,
        active_organization_id=active_org_id,
        active_role=active_role,
        memberships=memberships,
    )
