"""Tests for Supabase JWT verification, RBAC, anti-escalation, and org isolation."""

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
from app.models.organization import Organization, OrganizationMember, Profile
from app.models.soc import Alert, Asset, AuditLog, Incident

TEST_JWT_SECRET = "unit-test-supabase-jwt-secret-32-chars-min"
TEST_SUPABASE_URL = "https://unit-test.supabase.co"

ORG_A_ID = UUID("11111111-1111-4111-8111-111111111111")
ORG_B_ID = UUID("22222222-2222-4222-8222-222222222222")

ADMIN_A_ID = UUID("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa1")
ANALYST_A_ID = UUID("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa2")
VIEWER_A_ID = UUID("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa3")
ADMIN_B_ID = UUID("bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbb1")


def _make_token(user_id: UUID, email: str, expired: bool = False) -> str:
    now = datetime.now(timezone.utc)
    exp = now - timedelta(minutes=5) if expired else now + timedelta(minutes=30)
    payload = {
        "sub": str(user_id),
        "email": email,
        "aud": "authenticated",
        "iss": f"{TEST_SUPABASE_URL}/auth/v1",
        "exp": int(exp.timestamp()),
        "user_metadata": {"full_name": email.split("@")[0]},
    }
    return jwt.encode(payload, TEST_JWT_SECRET, algorithm="HS256")


@pytest.fixture()
def test_env() -> Generator[tuple[TestClient, sessionmaker[Session], dict[str, UUID]], None, None]:
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
        future=True,
    )
    Base.metadata.create_all(bind=engine)
    TestingSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)

    with TestingSessionLocal() as db:
        org_a = Organization(id=ORG_A_ID, name="Sentinel Labs", slug="sentinel-labs")
        org_b = Organization(id=ORG_B_ID, name="Aegis Corp", slug="aegis-corp")
        db.add_all([org_a, org_b])

        profiles = [
            Profile(
                id=ADMIN_A_ID,
                email="admin@sentinel.test",
                full_name="Admin A",
                default_organization_id=ORG_A_ID,
            ),
            Profile(
                id=ANALYST_A_ID,
                email="analyst@sentinel.test",
                full_name="Analyst A",
                default_organization_id=ORG_A_ID,
            ),
            Profile(
                id=VIEWER_A_ID,
                email="viewer@sentinel.test",
                full_name="Viewer A",
                default_organization_id=ORG_A_ID,
            ),
            Profile(
                id=ADMIN_B_ID,
                email="admin@aegis.test",
                full_name="Admin B",
                default_organization_id=ORG_B_ID,
            ),
        ]
        db.add_all(profiles)

        members = [
            OrganizationMember(
                id=uuid4(),
                organization_id=ORG_A_ID,
                user_id=ADMIN_A_ID,
                role="administrator",
            ),
            OrganizationMember(
                id=uuid4(),
                organization_id=ORG_A_ID,
                user_id=ANALYST_A_ID,
                role="soc_analyst",
            ),
            OrganizationMember(
                id=uuid4(),
                organization_id=ORG_A_ID,
                user_id=VIEWER_A_ID,
                role="viewer",
            ),
            OrganizationMember(
                id=uuid4(),
                organization_id=ORG_B_ID,
                user_id=ADMIN_B_ID,
                role="administrator",
            ),
        ]
        db.add_all(members)
        db.flush()

        viewer_membership_id = members[2].id

        alert_a = Alert(
            id=uuid4(),
            organization_id=ORG_A_ID,
            source="wazuh",
            title="Org A Critical SSH Brute Force",
            severity="critical",
            status="new",
        )
        alert_b = Alert(
            id=uuid4(),
            organization_id=ORG_B_ID,
            source="snort",
            title="Org B Gateway Probe",
            severity="medium",
            status="new",
        )
        asset_a = Asset(
            id=uuid4(),
            organization_id=ORG_A_ID,
            hostname="org-a-auth-01",
            ip_address="10.10.1.14",
        )
        incident_a = Incident(
            id=uuid4(),
            organization_id=ORG_A_ID,
            case_number="INC-A-001",
            title="Org A Incident",
            severity="high",
            status="open",
        )
        incident_b = Incident(
            id=uuid4(),
            organization_id=ORG_B_ID,
            case_number="INC-B-001",
            title="Org B Incident",
            severity="low",
            status="open",
        )
        db.add_all([alert_a, alert_b, asset_a, incident_a, incident_b])
        db.commit()

        ids = {
            "viewer_membership_id": viewer_membership_id,
            "alert_a_id": alert_a.id,
            "alert_b_id": alert_b.id,
        }

    test_settings = Settings(
        SUPABASE_URL=TEST_SUPABASE_URL,
        SUPABASE_JWT_SECRET=TEST_JWT_SECRET,
        SUPABASE_SECRET_KEY="unit-test-secret-key",
    )

    def _override_db() -> Generator[Session, None, None]:
        db = TestingSessionLocal()
        try:
            yield db
        finally:
            db.close()

    app = create_app(test_settings)
    app.dependency_overrides[get_settings] = lambda: test_settings
    app.dependency_overrides[require_db] = _override_db

    yield TestClient(app), TestingSessionLocal, ids
    Base.metadata.drop_all(bind=engine)


def test_authentication_required_and_expired_rejected(test_env) -> None:
    client, _, _ = test_env

    # Unauthenticated request rejected
    assert client.get("/api/v1/auth/me").status_code == 401
    assert client.get("/api/v1/alerts").status_code == 401

    # Expired token rejected
    expired_token = _make_token(ADMIN_A_ID, "admin@sentinel.test", expired=True)
    res = client.get(
        "/api/v1/auth/me",
        headers={"Authorization": f"Bearer {expired_token}"},
    )
    assert res.status_code == 401


def test_rbac_permissions_across_roles(test_env) -> None:
    client, _, ids = test_env
    admin_hdr = {"Authorization": f"Bearer {_make_token(ADMIN_A_ID, 'admin@sentinel.test')}"}
    analyst_hdr = {"Authorization": f"Bearer {_make_token(ANALYST_A_ID, 'analyst@sentinel.test')}"}
    viewer_hdr = {"Authorization": f"Bearer {_make_token(VIEWER_A_ID, 'viewer@sentinel.test')}"}

    # Viewer can read permitted dashboards (assets, alerts, incidents)
    assert client.get("/api/v1/assets", headers=viewer_hdr).status_code == 200
    assert client.get("/api/v1/alerts", headers=viewer_hdr).status_code == 200
    assert client.get("/api/v1/incidents", headers=viewer_hdr).status_code == 200

    # Viewer CANNOT triage alerts, create incidents/assets, read audit logs, or upload
    assert (
        client.patch(
            f"/api/v1/alerts/{ids['alert_a_id']}",
            headers=viewer_hdr,
            json={"status": "triaged"},
        ).status_code
        == 403
    )
    assert (
        client.post(
            "/api/v1/incidents",
            headers=viewer_hdr,
            json={"case_number": "INC-999", "title": "Unauthorized", "severity": "low"},
        ).status_code
        == 403
    )
    assert (
        client.post(
            "/api/v1/assets",
            headers=viewer_hdr,
            json={"hostname": "rogue-host", "ip_address": "10.0.0.99"},
        ).status_code
        == 403
    )
    assert client.get("/api/v1/audit-logs", headers=viewer_hdr).status_code == 403
    assert (
        client.post(
            "/api/v1/storage/signed-url",
            headers=viewer_hdr,
            json={"bucket": "evidence", "object_path": "dump.bin", "action": "upload"},
        ).status_code
        == 403
    )

    # SOC Analyst CAN triage alerts, create incidents, read audit logs
    assert (
        client.patch(
            f"/api/v1/alerts/{ids['alert_a_id']}",
            headers=analyst_hdr,
            json={"status": "triaged"},
        ).status_code
        == 200
    )
    assert (
        client.post(
            "/api/v1/incidents",
            headers=analyst_hdr,
            json={"case_number": "INC-A-002", "title": "Analyst Case", "severity": "high"},
        ).status_code
        == 201
    )
    assert client.get("/api/v1/audit-logs", headers=analyst_hdr).status_code == 200

    # SOC Analyst CANNOT create assets, configure integrations, or manage roles
    assert (
        client.post(
            "/api/v1/assets",
            headers=analyst_hdr,
            json={"hostname": "db-02", "ip_address": "10.0.0.22"},
        ).status_code
        == 403
    )
    assert (
        client.put(
            "/api/v1/integrations/wazuh",
            headers=analyst_hdr,
            json={"endpoint_url": "https://wazuh.local", "is_enabled": True},
        ).status_code
        == 403
    )

    # Administrator CAN create assets, update integrations, and promote/demote members
    assert (
        client.post(
            "/api/v1/assets",
            headers=admin_hdr,
            json={"hostname": "db-02", "ip_address": "10.0.0.22"},
        ).status_code
        == 201
    )
    assert (
        client.put(
            "/api/v1/integrations/wazuh",
            headers=admin_hdr,
            json={"endpoint_url": "https://wazuh.local", "is_enabled": True},
        ).status_code
        == 200
    )


def test_privilege_escalation_prevented(test_env) -> None:
    client, _, ids = test_env
    viewer_hdr = {"Authorization": f"Bearer {_make_token(VIEWER_A_ID, 'viewer@sentinel.test')}"}
    analyst_hdr = {"Authorization": f"Bearer {_make_token(ANALYST_A_ID, 'analyst@sentinel.test')}"}

    # Viewer cannot inject role field into profile update
    res = client.patch(
        "/api/v1/auth/profile",
        headers=viewer_hdr,
        json={"full_name": "Viewer A", "role": "administrator"},
    )
    assert res.status_code == 422

    # Viewer/Analyst cannot call admin role assignment endpoint
    res_viewer_role = client.patch(
        f"/api/v1/organizations/members/{ids['viewer_membership_id']}/role",
        headers=viewer_hdr,
        json={"role": "administrator"},
    )
    assert res_viewer_role.status_code == 403

    res_analyst_role = client.patch(
        f"/api/v1/organizations/members/{ids['viewer_membership_id']}/role",
        headers=analyst_hdr,
        json={"role": "administrator"},
    )
    assert res_analyst_role.status_code == 403

    # User cannot switch default_organization_id to an org they do not belong to
    res_org_switch = client.patch(
        "/api/v1/auth/profile",
        headers=viewer_hdr,
        json={"default_organization_id": str(ORG_B_ID)},
    )
    assert res_org_switch.status_code == 403


def test_cross_organization_isolation_and_audit(test_env) -> None:
    client, SessionLocal, ids = test_env
    admin_b_token = _make_token(ADMIN_B_ID, "admin@aegis.test")

    # Org B admin only sees Org B alerts and incidents
    res_alerts_b = client.get(
        "/api/v1/alerts",
        headers={"Authorization": f"Bearer {admin_b_token}"},
    )
    assert res_alerts_b.status_code == 200
    titles_b = [item["title"] for item in res_alerts_b.json()]
    assert titles_b == ["Org B Gateway Probe"]

    # Org B admin attempting to override X-Organization-Id to Org A is blocked (403)
    res_cross_org = client.get(
        "/api/v1/alerts",
        headers={
            "Authorization": f"Bearer {admin_b_token}",
            "X-Organization-Id": str(ORG_A_ID),
        },
    )
    assert res_cross_org.status_code == 403

    # Org B admin attempting to modify Org A alert directly returns 404 (filtered by Org B)
    res_cross_patch = client.patch(
        f"/api/v1/alerts/{ids['alert_a_id']}",
        headers={"Authorization": f"Bearer {admin_b_token}"},
        json={"status": "resolved"},
    )
    assert res_cross_patch.status_code == 404

    # Cross-org storage path prefix is rejected with 403
    res_cross_storage = client.post(
        "/api/v1/storage/signed-url",
        headers={"Authorization": f"Bearer {admin_b_token}"},
        json={
            "bucket": "evidence",
            "object_path": f"{ORG_A_ID}/memory.dmp",
            "action": "download",
        },
    )
    assert res_cross_storage.status_code == 403

    # Verify denied cross-org attempt was logged in Org A audit_logs
    with SessionLocal() as db:
        denied_log = db.scalar(
            select(AuditLog).where(
                AuditLog.organization_id == ORG_A_ID,
                AuditLog.action == "CROSS_ORG_ACCESS_ATTEMPT",
                AuditLog.outcome == "denied",
            )
        )
        assert denied_log is not None
