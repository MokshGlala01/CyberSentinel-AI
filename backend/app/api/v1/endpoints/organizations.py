"""Organization creation, invitations, membership, and RBAC management endpoints."""

import hashlib
import hmac
import re
import secrets
from datetime import datetime, timedelta, timezone
from typing import List
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError, ProgrammingError
from sqlalchemy.orm import Session

from app.api.deps import (
    OrgContext,
    get_current_claims,
    get_or_sync_profile,
    get_org_context,
    require_roles,
)
from app.core.config import Settings, get_settings
from app.core.security import AuthenticatedClaims
from app.db.session import require_db
from app.models.organization import (
    Organization,
    OrganizationInvitation,
    OrganizationMember,
    Profile,
)
from app.schemas.auth import (
    InvitationAcceptRequest,
    InvitationCreateRequest,
    InvitationCreateResponse,
    InvitationOut,
    MemberAddRequest,
    MemberOut,
    MemberRoleUpdateRequest,
    OrganizationCreateRequest,
    OrganizationCreateResponse,
)
from app.services.audit_service import record_audit_event

router = APIRouter(prefix="/organizations", tags=["Organizations"])


def _slugify_org_name(name: str) -> str:
    cleaned = re.sub(r"[^a-z0-9]+", "-", name.strip().lower()).strip("-")
    if len(cleaned) < 2:
        cleaned = f"org-{secrets.token_hex(3)}"
    return cleaned[:80]


def _hash_invite_token(raw_token: str) -> str:
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def _as_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _to_invitation_out(
    inv: OrganizationInvitation, org: Organization | None = None
) -> InvitationOut:
    effective_status = inv.status
    if effective_status == "pending" and _as_utc(inv.expires_at) <= datetime.now(
        timezone.utc
    ):
        effective_status = "expired"
    return InvitationOut(
        id=inv.id,
        organization_id=inv.organization_id,
        organization_name=org.name if org else None,
        organization_slug=org.slug if org else None,
        email=inv.email,
        role=inv.role,  # type: ignore[arg-type]
        status=effective_status,  # type: ignore[arg-type]
        expires_at=inv.expires_at,
        created_at=inv.created_at,
        accepted_at=inv.accepted_at,
    )


def _raise_if_invitations_table_missing(exc: Exception) -> None:
    raw = str(exc).lower()
    if "organization_invitations" in raw and (
        "does not exist" in raw or "no such table" in raw or "undefinedtable" in raw
    ):
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=(
                "Invitation table is not yet initialized. Apply migration "
                "015_organization_invitations.sql to enable invitations."
            ),
        ) from exc


@router.post(
    "",
    response_model=OrganizationCreateResponse,
    status_code=status.HTTP_201_CREATED,
)
def create_organization(
    request: Request,
    payload: OrganizationCreateRequest,
    claims: AuthenticatedClaims = Depends(get_current_claims),
    db: Session = Depends(require_db),
    settings: Settings = Depends(get_settings),
) -> OrganizationCreateResponse:
    """Create a brand-new isolated organization owned by the authenticated caller.

    Security guarantee: callers can NEVER attach to, overwrite, or gain roles inside
    any existing organization. Existing slugs strictly return 409 Conflict.
    """
    if not settings.ALLOW_SELF_SERVICE_ORG_CREATION:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=(
                "Self-service organization creation is disabled. Ask an existing "
                "Administrator for an invitation."
            ),
        )

    profile = get_or_sync_profile(db, claims)
    clean_name = payload.name.strip()
    if len(clean_name) < 2:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="Organization name must be at least 2 characters.",
        )

    slug = payload.slug.strip().lower() if payload.slug else _slugify_org_name(clean_name)

    owned_count = db.scalar(
        select(func.count(OrganizationMember.id)).where(
            OrganizationMember.user_id == profile.id,
            OrganizationMember.invited_by.is_(None),
        )
    ) or 0
    if owned_count >= settings.MAX_ORGS_PER_USER:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=(
                f"Maximum self-created organizations ({settings.MAX_ORGS_PER_USER}) "
                "reached for this account."
            ),
        )

    existing_org = db.scalar(select(Organization).where(Organization.slug == slug))
    if existing_org is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=(
                f"An organization with slug '{slug}' already exists. Request an "
                "invitation from its Administrator or choose a unique slug."
            ),
        )

    org = Organization(name=clean_name, slug=slug, plan_tier="starter", settings={})
    db.add(org)
    try:
        db.flush()
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="An organization with this slug already exists.",
        ) from exc

    membership = OrganizationMember(
        organization_id=org.id,
        user_id=profile.id,
        role="administrator",
        invited_by=None,
    )
    db.add(membership)
    if profile.default_organization_id is None:
        profile.default_organization_id = org.id
        db.add(profile)

    db.commit()
    db.refresh(org)

    record_audit_event(
        db,
        organization_id=org.id,
        actor_id=profile.id,
        action="ORGANIZATION_CREATED",
        resource_type="organization",
        resource_id=org.id,
        ip_address=request.client.host if request.client else None,
        metadata={"name": org.name, "slug": org.slug, "plan_tier": org.plan_tier},
    )

    return OrganizationCreateResponse(
        organization_id=org.id,
        organization_name=org.name,
        organization_slug=org.slug,
        plan_tier=org.plan_tier,
        role="administrator",
        created_at=org.created_at,
    )


@router.get("/invitations/mine", response_model=List[InvitationOut])
def list_my_pending_invitations(
    claims: AuthenticatedClaims = Depends(get_current_claims),
    db: Session = Depends(require_db),
) -> List[InvitationOut]:
    """Return pending unexpired invitations matching the caller's verified JWT email."""
    caller_email = claims.email.strip().lower()
    if not caller_email:
        return []

    now = datetime.now(timezone.utc)
    try:
        rows = db.execute(
            select(OrganizationInvitation, Organization)
            .join(Organization, OrganizationInvitation.organization_id == Organization.id)
            .where(
                func.lower(OrganizationInvitation.email) == caller_email,
                OrganizationInvitation.status == "pending",
            )
            .order_by(OrganizationInvitation.created_at.desc())
        ).all()
    except ProgrammingError as exc:
        db.rollback()
        _raise_if_invitations_table_missing(exc)
        raise

    return [
        _to_invitation_out(inv, org)
        for inv, org in rows
        if _as_utc(inv.expires_at) > now
    ]


@router.post("/invitations/accept", response_model=MemberOut)
def accept_organization_invitation(
    request: Request,
    payload: InvitationAcceptRequest,
    claims: AuthenticatedClaims = Depends(get_current_claims),
    db: Session = Depends(require_db),
) -> MemberOut:
    """Accept a valid pending invitation strictly bound to the caller's verified email."""
    if not payload.token and not payload.invitation_id:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="Provide either an invitation token or invitation_id.",
        )

    profile = get_or_sync_profile(db, claims)
    caller_email = (claims.email or profile.email).strip().lower()
    now = datetime.now(timezone.utc)

    try:
        invite: OrganizationInvitation | None = None
        if payload.token:
            candidate_hash = _hash_invite_token(payload.token.strip())
            invite = db.scalar(
                select(OrganizationInvitation).where(
                    OrganizationInvitation.token_hash == candidate_hash
                )
            )
            if invite is not None and not hmac.compare_digest(
                invite.token_hash, candidate_hash
            ):
                invite = None
        elif payload.invitation_id:
            invite = db.get(OrganizationInvitation, payload.invitation_id)
    except ProgrammingError as exc:
        db.rollback()
        _raise_if_invitations_table_missing(exc)
        raise

    if invite is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Invitation not found or invalid.",
        )

    if invite.email.strip().lower() != caller_email:
        record_audit_event(
            db,
            organization_id=invite.organization_id,
            actor_id=profile.id,
            action="INVITATION_EMAIL_MISMATCH",
            resource_type="organization_invitation",
            resource_id=invite.id,
            outcome="denied",
            ip_address=request.client.host if request.client else None,
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="This invitation is issued for a different email address.",
        )

    if invite.status != "pending":
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Invitation is no longer active (status: {invite.status}).",
        )

    if _as_utc(invite.expires_at) <= now:
        invite.status = "expired"
        db.add(invite)
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_410_GONE,
            detail="Invitation has expired. Request a new invitation from an Administrator.",
        )

    existing_member = db.scalar(
        select(OrganizationMember).where(
            OrganizationMember.organization_id == invite.organization_id,
            OrganizationMember.user_id == profile.id,
        )
    )
    if existing_member is not None:
        invite.status = "accepted"
        invite.accepted_by = profile.id
        invite.accepted_at = now
        db.add(invite)
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="You are already a member of this organization.",
        )

    member = OrganizationMember(
        organization_id=invite.organization_id,
        user_id=profile.id,
        role=invite.role,
        invited_by=invite.invited_by,
    )
    db.add(member)

    invite.status = "accepted"
    invite.accepted_by = profile.id
    invite.accepted_at = now
    db.add(invite)

    if profile.default_organization_id is None:
        profile.default_organization_id = invite.organization_id
        db.add(profile)

    db.commit()
    db.refresh(member)

    record_audit_event(
        db,
        organization_id=invite.organization_id,
        actor_id=profile.id,
        action="INVITATION_ACCEPTED",
        resource_type="organization_member",
        resource_id=member.id,
        ip_address=request.client.host if request.client else None,
        metadata={"invitation_id": str(invite.id), "assigned_role": member.role},
    )

    return MemberOut(
        membership_id=member.id,
        user_id=profile.id,
        email=profile.email,
        full_name=profile.full_name,
        role=member.role,  # type: ignore[arg-type]
        joined_at=member.joined_at,
    )


@router.get("/invitations", response_model=List[InvitationOut])
def list_organization_invitations(
    ctx: OrgContext = Depends(require_roles("administrator")),
    db: Session = Depends(require_db),
) -> List[InvitationOut]:
    """Administrator-only listing of invitations for the active organization."""
    try:
        rows = list(
            db.scalars(
                select(OrganizationInvitation)
                .where(OrganizationInvitation.organization_id == ctx.organization.id)
                .order_by(OrganizationInvitation.created_at.desc())
            ).all()
        )
    except ProgrammingError as exc:
        db.rollback()
        _raise_if_invitations_table_missing(exc)
        raise

    return [_to_invitation_out(inv, ctx.organization) for inv in rows]


@router.post(
    "/invitations",
    response_model=InvitationCreateResponse,
    status_code=status.HTTP_201_CREATED,
)
def create_organization_invitation(
    request: Request,
    payload: InvitationCreateRequest,
    ctx: OrgContext = Depends(require_roles("administrator")),
    db: Session = Depends(require_db),
) -> InvitationCreateResponse:
    """Administrator-only endpoint to create a hashed, expiring invitation token."""
    target_email = payload.email.strip().lower()
    if "@" not in target_email or "." not in target_email.split("@", 1)[-1]:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="Please provide a valid email address.",
        )

    existing_profile = db.scalar(
        select(Profile).where(func.lower(Profile.email) == target_email)
    )
    if existing_profile is not None:
        existing_member = db.scalar(
            select(OrganizationMember).where(
                OrganizationMember.organization_id == ctx.organization.id,
                OrganizationMember.user_id == existing_profile.id,
            )
        )
        if existing_member is not None:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="This user is already a member of the organization.",
            )

    try:
        pending_dup = db.scalar(
            select(OrganizationInvitation).where(
                OrganizationInvitation.organization_id == ctx.organization.id,
                func.lower(OrganizationInvitation.email) == target_email,
                OrganizationInvitation.status == "pending",
            )
        )
    except ProgrammingError as exc:
        db.rollback()
        _raise_if_invitations_table_missing(exc)
        raise

    now = datetime.now(timezone.utc)
    if pending_dup is not None:
        if _as_utc(pending_dup.expires_at) > now:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="An active pending invitation already exists for this email.",
            )
        pending_dup.status = "expired"
        db.add(pending_dup)
        db.flush()

    raw_token = secrets.token_urlsafe(32)
    invite = OrganizationInvitation(
        organization_id=ctx.organization.id,
        email=target_email,
        role=payload.role,
        token_hash=_hash_invite_token(raw_token),
        invited_by=ctx.user_id,
        status="pending",
        expires_at=now + timedelta(hours=payload.expires_in_hours),
    )
    db.add(invite)
    db.commit()
    db.refresh(invite)

    record_audit_event(
        db,
        organization_id=ctx.organization.id,
        actor_id=ctx.user_id,
        action="INVITATION_CREATED",
        resource_type="organization_invitation",
        resource_id=invite.id,
        ip_address=request.client.host if request.client else None,
        metadata={
            "target_email": target_email,
            "assigned_role": payload.role,
            "expires_in_hours": payload.expires_in_hours,
        },
    )

    out = _to_invitation_out(invite, ctx.organization)
    return InvitationCreateResponse(**out.model_dump(), invite_token=raw_token)


@router.delete("/invitations/{invitation_id}", response_model=InvitationOut)
def revoke_organization_invitation(
    invitation_id: UUID,
    request: Request,
    ctx: OrgContext = Depends(require_roles("administrator")),
    db: Session = Depends(require_db),
) -> InvitationOut:
    """Administrator-only endpoint to revoke a pending invitation."""
    try:
        invite = db.scalar(
            select(OrganizationInvitation).where(
                OrganizationInvitation.id == invitation_id,
                OrganizationInvitation.organization_id == ctx.organization.id,
            )
        )
    except ProgrammingError as exc:
        db.rollback()
        _raise_if_invitations_table_missing(exc)
        raise

    if invite is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Invitation not found in active organization.",
        )
    if invite.status != "pending":
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Only pending invitations can be revoked (status: {invite.status}).",
        )

    invite.status = "revoked"
    db.add(invite)
    db.commit()
    db.refresh(invite)

    record_audit_event(
        db,
        organization_id=ctx.organization.id,
        actor_id=ctx.user_id,
        action="INVITATION_REVOKED",
        resource_type="organization_invitation",
        resource_id=invite.id,
        ip_address=request.client.host if request.client else None,
        metadata={"target_email": invite.email},
    )
    return _to_invitation_out(invite, ctx.organization)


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
    profile = db.scalar(
        select(Profile).where(func.lower(Profile.email) == payload.email.strip().lower())
    )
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
