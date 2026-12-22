"""FastAPI dependencies for authentication, organization isolation, and RBAC."""

from dataclasses import dataclass
from typing import Callable
from uuid import UUID

from fastapi import Depends, Header, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.core.security import AuthenticatedClaims, verify_supabase_jwt
from app.db.session import require_db
from app.models.organization import Organization, OrganizationMember, Profile
from app.schemas.auth import RoleType
from app.services.audit_service import record_audit_event

_bearer_scheme = HTTPBearer(auto_error=False)


@dataclass(frozen=True)
class OrgContext:
    """Verified user, organization boundary, and server-side RBAC role."""

    user_id: UUID
    email: str
    profile: Profile
    organization: Organization
    role: RoleType


def get_current_claims(
    credentials: HTTPAuthorizationCredentials | None = Depends(_bearer_scheme),
    settings: Settings = Depends(get_settings),
) -> AuthenticatedClaims:
    """Verify the Bearer JWT from the Authorization header."""
    if credentials is None or credentials.scheme.lower() != "bearer":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required.",
            headers={"WWW-Authenticate": "Bearer"},
        )
    return verify_supabase_jwt(credentials.credentials, settings)


def get_or_sync_profile(db: Session, claims: AuthenticatedClaims) -> Profile:
    """Fetch the user's profile or create a baseline unprivileged profile."""
    profile = db.get(Profile, claims.user_id)
    if profile is None:
        profile = Profile(
            id=claims.user_id,
            email=claims.email,
            full_name=claims.full_name or None,
        )
        db.add(profile)
        try:
            db.commit()
        except IntegrityError as exc:
            db.rollback()
            existing = db.get(Profile, claims.user_id)
            if existing is not None:
                return existing
            if "profiles_id_fkey" in str(getattr(exc, "orig", exc)):
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail=(
                        "Authenticated user is missing from database auth.users. "
                        "Use the matching Supabase DATABASE_URL or sync the user "
                        "into local auth.users."
                    ),
                ) from exc
            raise
        db.refresh(profile)
    return profile


def get_org_context(
    request: Request,
    claims: AuthenticatedClaims = Depends(get_current_claims),
    db: Session = Depends(require_db),
    x_organization_id: UUID | None = Header(default=None, alias="X-Organization-Id"),
) -> OrgContext:
    """Resolve and strictly verify organization membership for the caller."""
    profile = get_or_sync_profile(db, claims)

    target_org_id = x_organization_id or profile.default_organization_id
    if target_org_id is None:
        first_membership = db.scalar(
            select(OrganizationMember)
            .where(OrganizationMember.user_id == claims.user_id)
            .order_by(OrganizationMember.joined_at.asc())
        )
        if first_membership is None:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="User does not belong to any organization.",
            )
        target_org_id = first_membership.organization_id

    membership = db.scalar(
        select(OrganizationMember).where(
            OrganizationMember.organization_id == target_org_id,
            OrganizationMember.user_id == claims.user_id,
        )
    )
    if membership is None:
        org_exists = db.get(Organization, target_org_id)
        if org_exists is not None:
            record_audit_event(
                db,
                organization_id=target_org_id,
                actor_id=claims.user_id,
                action="CROSS_ORG_ACCESS_ATTEMPT",
                resource_type="organization",
                resource_id=target_org_id,
                outcome="denied",
                ip_address=request.client.host if request.client else None,
            )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Access denied for the requested organization.",
        )

    organization = db.get(Organization, target_org_id)
    if organization is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Organization not found.",
        )

    return OrgContext(
        user_id=claims.user_id,
        email=claims.email,
        profile=profile,
        organization=organization,
        role=membership.role,  # type: ignore[arg-type]
    )


def require_roles(*allowed_roles: RoleType) -> Callable[..., OrgContext]:
    """Dependency factory enforcing server-side RBAC within the active organization."""

    def _dependency(
        request: Request,
        ctx: OrgContext = Depends(get_org_context),
        db: Session = Depends(require_db),
    ) -> OrgContext:
        if ctx.role not in allowed_roles:
            record_audit_event(
                db,
                organization_id=ctx.organization.id,
                actor_id=ctx.user_id,
                action="RBAC_PERMISSION_DENIED",
                resource_type="endpoint",
                outcome="denied",
                ip_address=request.client.host if request.client else None,
                metadata={
                    "path": request.url.path,
                    "method": request.method,
                    "caller_role": ctx.role,
                    "required_roles": list(allowed_roles),
                },
            )
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Insufficient permissions. Required role: {', '.join(allowed_roles)}.",
            )
        return ctx

    return _dependency
