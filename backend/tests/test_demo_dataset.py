"""Tests for full organization-scoped synthetic dataset seeding, isolation, and reset."""

from datetime import datetime, timedelta, timezone
from typing import Generator
from uuid import UUID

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
from app.models.soc import AuditLog, Incident, SecurityEvent

TEST_JWT_SECRET = "unit-test-demo-seed-jwt-secret-32-chars"
TEST_SUPABASE_URL = "https://unit-test-demo-seed.supabase.co"

ORG_A_ID = UUID("11111111-1111-4111-8111-111111111111")
ORG_B_ID = UUID("22222222-2222-4222-8222-222222222222")
ADMIN_A_ID = UUID("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa1")
ANALYST_A_ID = UUID("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa2")
VIEWER_A_ID = UUID("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa3")
ADMIN_B_ID = UUID("bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbb1")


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
def demo_env() -> Generator[tuple[TestClient, sessionmaker[Session]], None, None]:
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
        future=True,
    )
    Base.metadata.create_all(bind=engine)
    TestingSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)

    with TestingSessionLocal() as db:
        db.add_all(
            [
                Organization(id=ORG_A_ID, name="CyberSentinel AI", slug="cybersentinel-ai"),
                Organization(id=ORG_B_ID, name="Other Org", slug="other-org"),
                Profile(
                    id=ADMIN_A_ID,
                    email="admin-a@test.local",
                    default_organization_id=ORG_A_ID,
                ),
                Profile(
                    id=ANALYST_A_ID,
                    email="analyst-a@test.local",
                    default_organization_id=ORG_A_ID,
                ),
                Profile(
                    id=VIEWER_A_ID,
                    email="viewer-a@test.local",
                    default_organization_id=ORG_A_ID,
                ),
                Profile(
                    id=ADMIN_B_ID,
                    email="admin-b@test.local",
                    default_organization_id=ORG_B_ID,
                ),
                OrganizationMember(
                    organization_id=ORG_A_ID, user_id=ADMIN_A_ID, role="administrator"
                ),
                OrganizationMember(
                    organization_id=ORG_A_ID, user_id=ANALYST_A_ID, role="soc_analyst"
                ),
                OrganizationMember(
                    organization_id=ORG_A_ID, user_id=VIEWER_A_ID, role="viewer"
                ),
                OrganizationMember(
                    organization_id=ORG_B_ID, user_id=ADMIN_B_ID, role="administrator"
                ),
            ]
        )
        db.commit()

    def _override_settings() -> Settings:
        return Settings(
            DATABASE_URL="sqlite://",
            SUPABASE_URL=TEST_SUPABASE_URL,
            SUPABASE_JWT_SECRET=TEST_JWT_SECRET,
            RATE_LIMIT_ENABLED=False,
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


def test_seed_idempotent_isolated_and_reset_preserves_live_data(
    demo_env: tuple[TestClient, sessionmaker[Session]],
) -> None:
    client, SessionLocal = demo_env
    admin_a = {
        "Authorization": f"Bearer {_token(ADMIN_A_ID, 'admin-a@test.local')}",
        "X-Organization-Id": str(ORG_A_ID),
    }
    analyst_a = {
        "Authorization": f"Bearer {_token(ANALYST_A_ID, 'analyst-a@test.local')}",
        "X-Organization-Id": str(ORG_A_ID),
    }
    viewer_a = {
        "Authorization": f"Bearer {_token(VIEWER_A_ID, 'viewer-a@test.local')}",
        "X-Organization-Id": str(ORG_A_ID),
    }
    admin_b = {
        "Authorization": f"Bearer {_token(ADMIN_B_ID, 'admin-b@test.local')}",
        "X-Organization-Id": str(ORG_B_ID),
    }

    # Only administrators can seed or reset synthetic datasets
    assert client.post("/api/v1/demo-dataset/seed", headers=viewer_a).status_code == 403
    assert client.post("/api/v1/demo-dataset/seed", headers=analyst_a).status_code == 403
    assert (
        client.post(
            "/api/v1/demo-dataset/reset", headers=analyst_a, json={"confirm": True}
        ).status_code
        == 403
    )

    # Seed one real live event and incident in Org A before demo seeding
    with SessionLocal() as db:
        db.add(
            SecurityEvent(
                organization_id=ORG_A_ID,
                source="wazuh",
                event_type="real_login",
                severity="high",
                description="Real live production telemetry",
                ingest_source_type="live",
                is_synthetic=False,
            )
        )
        db.add(
            Incident(
                organization_id=ORG_A_ID,
                case_number="LIVE-INC-001",
                title="Real Live Incident",
                severity="critical",
                status="new",
                is_synthetic=False,
            )
        )
        db.commit()

    # Admin A seeds the complete synthetic dataset
    seed_res = client.post("/api/v1/demo-dataset/seed", headers=admin_a)
    assert seed_res.status_code == 201
    counts = seed_res.json()["status"]["synthetic_counts"]
    assert counts["security_events"] == 220
    assert counts["assets"] == 10
    assert counts["agents"] == 6
    assert counts["alerts"] >= 30
    assert counts["incidents"] == 12
    assert counts["forensic_cases"] == 8
    assert counts["evidence_files"] == 15
    assert counts["threat_indicators"] == 20
    assert counts["vulnerability_findings"] == 25
    assert counts["ml_predictions"] == 12
    assert counts["automation_executions"] == 8
    assert counts["notifications"] == 8
    assert counts["audit_logs"] >= 6
    assert counts["report_records"] == 2

    # Idempotency: second seed inserts zero duplicate rows
    seed_again = client.post("/api/v1/demo-dataset/seed", headers=admin_a)
    assert seed_again.status_code == 201
    assert sum(seed_again.json()["inserted_counts"].values()) == 0

    # Strict Live vs Synthetic dashboard isolation
    live_dash = client.get("/api/v1/dashboard?dataset_mode=live", headers=admin_a)
    assert live_dash.status_code == 200
    assert live_dash.json()["total_events"] == 1
    assert live_dash.json()["active_incidents"] == 1
    assert live_dash.json()["monitored_endpoints"] == 0

    synth_dash = client.get("/api/v1/dashboard?dataset_mode=synthetic", headers=admin_a)
    assert synth_dash.status_code == 200
    assert synth_dash.json()["total_events"] == 220
    assert synth_dash.json()["monitored_endpoints"] == 10
    assert synth_dash.json()["active_incidents"] + synth_dash.json()["resolved_incidents"] == 12

    # Cross-organization isolation: Org B sees zero synthetic records
    org_b_status = client.get("/api/v1/demo-dataset/status", headers=admin_b)
    assert org_b_status.status_code == 200
    assert org_b_status.json()["synthetic_total"] == 0

    # Explicit confirmation required to reset
    assert (
        client.post(
            "/api/v1/demo-dataset/reset", headers=admin_a, json={"confirm": False}
        ).status_code
        == 400
    )

    # Reset deletes ONLY synthetic records; live records & immutable audit logs remain
    reset_res = client.post(
        "/api/v1/demo-dataset/reset", headers=admin_a, json={"confirm": True}
    )
    assert reset_res.status_code == 200
    assert reset_res.json()["immutable_audit_logs_preserved"] is True
    assert reset_res.json()["removed_counts"]["security_events"] == 220
    assert reset_res.json()["removed_counts"]["incidents"] == 12

    with SessionLocal() as db:
        remaining_live_events = list(
            db.scalars(
                select(SecurityEvent).where(
                    SecurityEvent.organization_id == ORG_A_ID,
                    SecurityEvent.is_synthetic.is_(False),
                )
            ).all()
        )
        remaining_live_incidents = list(
            db.scalars(
                select(Incident).where(
                    Incident.organization_id == ORG_A_ID,
                    Incident.is_synthetic.is_(False),
                )
            ).all()
        )
        audit_actions = {
            a.action
            for a in db.scalars(
                select(AuditLog).where(AuditLog.organization_id == ORG_A_ID)
            ).all()
        }

    assert len(remaining_live_events) == 1
    assert len(remaining_live_incidents) == 1
    assert "DEMO_DATASET_SEEDED" in audit_actions
    assert "DEMO_DATASET_RESET" in audit_actions
