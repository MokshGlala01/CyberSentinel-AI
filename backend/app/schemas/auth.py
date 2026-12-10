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
