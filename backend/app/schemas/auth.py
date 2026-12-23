"""Pydantic schemas for authentication, user profiles, and organization RBAC."""

from datetime import datetime
from typing import List, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field

RoleType = Literal["administrator", "soc_analyst", "viewer"]


class OrganizationMembershipOut(BaseModel):
    """Organization membership summary for the authenticated user."""

    organization_id: UUID
    organization_name: str
    organization_slug: str
    role: RoleType


class CurrentUserResponse(BaseModel):
    """Authenticated user profile, active organization, and role context."""

    user_id: UUID
    email: str
    full_name: str | None
    default_organization_id: UUID | None
    active_organization_id: UUID | None
    active_role: RoleType | None
    memberships: List[OrganizationMembershipOut]


class ProfileUpdateRequest(BaseModel):
    """Self-service profile update (strictly excludes role fields)."""

    model_config = ConfigDict(extra="forbid")

    full_name: str | None = Field(default=None, min_length=1, max_length=255)
    default_organization_id: UUID | None = None


class MemberOut(BaseModel):
    """Organization member record visible to administrators."""

    membership_id: UUID
    user_id: UUID
    email: str
    full_name: str | None
    role: RoleType
    joined_at: datetime


class MemberRoleUpdateRequest(BaseModel):
    """Administrator-only request to update a member's RBAC role."""

    model_config = ConfigDict(extra="forbid")

    role: RoleType


class MemberAddRequest(BaseModel):
    """Administrator-only request to add an existing profile to the organization."""

    model_config = ConfigDict(extra="forbid")

    email: str
    role: RoleType = "viewer"


class OrganizationCreateRequest(BaseModel):
    """Create a brand-new isolated organization (caller cannot specify role/tier/id)."""

    model_config = ConfigDict(extra="forbid")

    name: str = Field(..., min_length=2, max_length=120)
    slug: str | None = Field(
        default=None, min_length=2, max_length=80, pattern=r"^[a-z0-9-]+$"
    )


class OrganizationCreateResponse(BaseModel):
    """Created isolated organization and the caller's initial owner membership."""

    organization_id: UUID
    organization_name: str
    organization_slug: str
    plan_tier: str
    role: RoleType
    created_at: datetime


class InvitationCreateRequest(BaseModel):
    """Administrator-only request to issue an expiring single-use invite token."""

    model_config = ConfigDict(extra="forbid")

    email: str = Field(..., min_length=3, max_length=320)
    role: RoleType = "viewer"
    expires_in_hours: int = Field(default=72, ge=1, le=168)


class InvitationOut(BaseModel):
    """Organization invitation summary (never exposes token_hash)."""

    id: UUID
    organization_id: UUID
    organization_name: str | None = None
    organization_slug: str | None = None
    email: str
    role: RoleType
    status: Literal["pending", "accepted", "revoked", "expired"]
    expires_at: datetime
    created_at: datetime
    accepted_at: datetime | None = None


class InvitationCreateResponse(InvitationOut):
    """One-time response including the plaintext invite token for admin delivery."""

    invite_token: str


class InvitationAcceptRequest(BaseModel):
    """Redeem an invitation strictly bound to the caller's verified JWT email."""

    model_config = ConfigDict(extra="forbid")

    token: str | None = Field(default=None, min_length=16, max_length=256)
    invitation_id: UUID | None = None
