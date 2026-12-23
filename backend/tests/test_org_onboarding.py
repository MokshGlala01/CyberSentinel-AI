"""Tests for secure organization creation, invitations, RBAC, and incident access."""

from datetime import datetime, timedelta, timezone
from typing import Generator
from uuid import UUID, uuid4

import jwt
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from app.core.config import Settings, get_settings
from app.db.base import Base
from app.db.session import require_db
from app.main import create_app
from app.models.organization import (
    Organization,
    OrganizationInvitation,
    OrganizationMember,
    Profile,
)
from app.models.soc import AuditLog

TEST_JWT_SECRET = "unit-test-onboarding-jwt-secret-32-chars"
TEST_SUPABASE_URL = "https://unit-test-onboarding.supabase.co"

ORG_A_ID = UUID("11111111-1111-4111-8111-111111111111")
ADMIN_A_ID = UUID("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa1")
NEW_USER_ID = UUID("cccccccc-cccc-4ccc-8ccc-ccccccccccc1")
OTHER_USER_ID = UUID("dddddddd-dddd-4ddd-8ddd-ddddddddddd1")


def _token(user_id: UUID, email: str) -> str:
    now = datetime.now(timezone.utc)
    return jwt.encode(
        {
            "sub": str(user_id),
            "email": email,
            "aud": "authenticated",
            "iss": f"{TEST_SUPABASE_URL}/auth/v1",
            "exp": int((now + timedelta(minutes=30)).timestamp()),
            "user_metadata": {"full_name": email.split("@")[0]},
        },
        TEST_JWT_SECRET,
        algorithm="HS256",
    )


@pytest.fixture()
def onboarding_env() -> Generator[tuple[TestClient, sessionmaker[Session]], None, None]:
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
        future=True,
    )
    Base.metadata.create_all(bind=engine)
    TestingSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)

    with TestingSessionLocal() as db:
        db.add(Organization(id=ORG_A_ID, name="CyberSentinel Lab", slug="cybersentinel-lab"))
        db.add(
            Profile(
                id=ADMIN_A_ID,
                email="owner@sentinel.test",
                full_name="Owner Admin",
                default_organization_id=ORG_A_ID,
            )
        )
        db.add(
            OrganizationMember(
                organization_id=ORG_A_ID,
                user_id=ADMIN_A_ID,
                role="administrator",
                invited_by=None,
            )
        )
        db.commit()

    def _override_settings() -> Settings:
        return Settings(
            DATABASE_URL="sqlite://",
            SUPABASE_URL=TEST_SUPABASE_URL,
            SUPABASE_JWT_SECRET=TEST_JWT_SECRET,
            RATE_LIMIT_ENABLED=False,
            ALLOW_SELF_SERVICE_ORG_CREATION=True,
            MAX_ORGS_PER_USER=2,
        )

    def _override_db() -> Generator[Session, None, None]:
        db = TestingSessionLocal()
        try:
            yield db
        finally:
            db.close()

    app = create_app(_override_settings())
    app.dependency_overrides[get_settings] = _override_settings
    app.dependency_overrides[require_db] = _override_db

    yield TestClient(app), TestingSessionLocal
    engine.dispose()


def test_new_user_without_org_cannot_escalate_or_hijack_existing_org(
    onboarding_env: tuple[TestClient, sessionmaker[Session]],
) -> None:
    client, _ = onboarding_env
    new_headers = {"Authorization": f"Bearer {_token(NEW_USER_ID, 'new@example.test')}"}

    # Auth succeeds with empty memberships and null role
    me = client.get("/api/v1/auth/me", headers=new_headers)
    assert me.status_code == 200
    assert me.json()["memberships"] == []
    assert me.json()["active_role"] is None

    # Incident endpoints strictly deny users without organization membership
    inc_get = client.get("/api/v1/incidents", headers=new_headers)
    assert inc_get.status_code == 403
    assert "does not belong to any organization" in inc_get.json()["detail"]

    inc_post = client.post(
        "/api/v1/incidents",
        headers=new_headers,
        json={"title": "Unauthorized attempt", "severity": "high"},
    )
    assert inc_post.status_code == 403

    # Caller cannot pass role or plan_tier when creating an organization
    bad_payload = client.post(
        "/api/v1/organizations",
        headers=new_headers,
        json={"name": "Rogue", "role": "administrator"},
    )
    assert bad_payload.status_code == 422

    # Caller cannot hijack an existing organization slug
    hijack = client.post(
        "/api/v1/organizations",
        headers=new_headers,
        json={"name": "Fake Copy", "slug": "cybersentinel-lab"},
    )
    assert hijack.status_code == 409

    # Caller cannot access existing Org A via header
    cross = client.get(
        "/api/v1/incidents",
        headers={**new_headers, "X-Organization-Id": str(ORG_A_ID)},
    )
    assert cross.status_code == 403

    # Caller can create a brand-new isolated organization (owner of THAT org only)
    created = client.post(
        "/api/v1/organizations",
        headers=new_headers,
        json={"name": "Isolated Tenant One"},
    )
    assert created.status_code == 201
    new_org_id = created.json()["organization_id"]
    assert new_org_id != str(ORG_A_ID)
    assert created.json()["role"] == "administrator"
    assert created.json()["plan_tier"] == "starter"

    # Still blocked from Org A
    still_blocked = client.get(
        "/api/v1/incidents",
        headers={**new_headers, "X-Organization-Id": str(ORG_A_ID)},
    )
    assert still_blocked.status_code == 403

    # Respects MAX_ORGS_PER_USER=2 limit
    second = client.post(
        "/api/v1/organizations",
        headers=new_headers,
        json={"name": "Isolated Tenant Two"},
    )
    assert second.status_code == 201
    third = client.post(
        "/api/v1/organizations",
        headers=new_headers,
        json={"name": "Isolated Tenant Three"},
    )
    assert third.status_code == 403


def test_invitation_lifecycle_email_binding_rbac_and_incident_creation(
    onboarding_env: tuple[TestClient, sessionmaker[Session]],
) -> None:
    client, SessionLocal = onboarding_env
    admin_headers = {
        "Authorization": f"Bearer {_token(ADMIN_A_ID, 'owner@sentinel.test')}",
        "X-Organization-Id": str(ORG_A_ID),
    }
    invited_headers = {
        "Authorization": f"Bearer {_token(NEW_USER_ID, 'analyst@sentinel.test')}"
    }
    wrong_headers = {
        "Authorization": f"Bearer {_token(OTHER_USER_ID, 'attacker@evil.test')}"
    }

    # Admin creates a soc_analyst invitation; plaintext token is NOT stored in DB
    inv_res = client.post(
        "/api/v1/organizations/invitations",
        headers=admin_headers,
        json={"email": "analyst@sentinel.test", "role": "soc_analyst", "expires_in_hours": 24},
    )
    assert inv_res.status_code == 201
    invite_data = inv_res.json()
    raw_token = invite_data["invite_token"]
    invite_id = invite_data["id"]
    assert invite_data["role"] == "soc_analyst"

    with SessionLocal() as db:
        row = db.get(OrganizationInvitation, UUID(invite_id))
        assert row is not None
        assert row.token_hash != raw_token
        assert len(row.token_hash) == 64

    # Listing invitations never exposes token_hash
    admin_list = client.get("/api/v1/organizations/invitations", headers=admin_headers)
    assert admin_list.status_code == 200
    assert "token_hash" not in admin_list.text
    assert "invite_token" not in admin_list.text

    # Wrong-email user cannot redeem someone else's token
    wrong_redeem = client.post(
        "/api/v1/organizations/invitations/accept",
        headers=wrong_headers,
        json={"token": raw_token},
    )
    assert wrong_redeem.status_code == 403

    # Attacker cannot override role on accept
    role_tamper = client.post(
        "/api/v1/organizations/invitations/accept",
        headers=invited_headers,
        json={"token": raw_token, "role": "administrator"},
    )
    assert role_tamper.status_code == 422

    # Invited user sees pending invite via /mine and accepts it
    mine = client.get("/api/v1/organizations/invitations/mine", headers=invited_headers)
    assert mine.status_code == 200
    assert len(mine.json()) == 1
    assert mine.json()[0]["id"] == invite_id

    accepted = client.post(
        "/api/v1/organizations/invitations/accept",
        headers=invited_headers,
        json={"token": raw_token},
    )
    assert accepted.status_code == 200
    assert accepted.json()["role"] == "soc_analyst"

    # Token is single-use
    reuse = client.post(
        "/api/v1/organizations/invitations/accept",
        headers=invited_headers,
        json={"token": raw_token},
    )
    assert reuse.status_code == 409

    # Newly onboarded SOC Analyst CAN create & read incidents in Org A
    inc_create = client.post(
        "/api/v1/incidents",
        headers={**invited_headers, "X-Organization-Id": str(ORG_A_ID)},
        json={
            "title": "Onboarded Analyst Test Case",
            "severity": "high",
            "category": "Unauthorized Access",
        },
    )
    assert inc_create.status_code == 201
    inc_list = client.get(
        "/api/v1/incidents",
        headers={**invited_headers, "X-Organization-Id": str(ORG_A_ID)},
    )
    assert inc_list.status_code == 200
    assert any(i["title"] == "Onboarded Analyst Test Case" for i in inc_list.json())

    # Newly onboarded SOC Analyst CANNOT issue admin invitations
    forbidden_inv = client.post(
        "/api/v1/organizations/invitations",
        headers={**invited_headers, "X-Organization-Id": str(ORG_A_ID)},
        json={"email": "third@sentinel.test", "role": "administrator"},
    )
    assert forbidden_inv.status_code == 403

    # Verify audit records exist for mismatch and acceptance
    with SessionLocal() as db:
        actions = {
            a.action
            for a in db.scalars(
                select(AuditLog).where(AuditLog.organization_id == ORG_A_ID)
            ).all()
        }
    assert "INVITATION_CREATED" in actions
    assert "INVITATION_EMAIL_MISMATCH" in actions
    assert "INVITATION_ACCEPTED" in actions
    assert "INCIDENT_CREATED" in actions


def test_revoked_and_expired_invitations_are_rejected(
    onboarding_env: tuple[TestClient, sessionmaker[Session]],
) -> None:
    client, SessionLocal = onboarding_env
    admin_headers = {
        "Authorization": f"Bearer {_token(ADMIN_A_ID, 'owner@sentinel.test')}",
        "X-Organization-Id": str(ORG_A_ID),
    }
    user_headers = {
        "Authorization": f"Bearer {_token(NEW_USER_ID, 'revoke@sentinel.test')}"
    }

    inv = client.post(
        "/api/v1/organizations/invitations",
        headers=admin_headers,
        json={"email": "revoke@sentinel.test"},
    )
    assert inv.status_code == 201
    assert inv.json()["role"] == "viewer"  # least-privilege default
    inv_id = inv.json()["id"]
    raw_token = inv.json()["invite_token"]

    revoked = client.delete(
        f"/api/v1/organizations/invitations/{inv_id}", headers=admin_headers
    )
    assert revoked.status_code == 200
    assert revoked.json()["status"] == "revoked"

    accept_revoked = client.post(
        "/api/v1/organizations/invitations/accept",
        headers=user_headers,
        json={"token": raw_token},
    )
    assert accept_revoked.status_code == 409

    # Expired invitation returns 410 Gone
    expired_id = uuid4()
    with SessionLocal() as db:
        db.add(
            OrganizationInvitation(
                id=expired_id,
                organization_id=ORG_A_ID,
                email="expired@sentinel.test",
                role="viewer",
                token_hash="0" * 64,
                status="pending",
                expires_at=datetime.now(timezone.utc) - timedelta(hours=1),
            )
        )
        db.commit()

    exp_res = client.post(
        "/api/v1/organizations/invitations/accept",
        headers={
            "Authorization": f"Bearer {_token(OTHER_USER_ID, 'expired@sentinel.test')}"
        },
        json={"invitation_id": str(expired_id)},
    )
    assert exp_res.status_code == 410
