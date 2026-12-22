"""Phase 5 automated tests for correlation engine, alerts, and incident response lifecycle."""

import json
from datetime import datetime, timedelta, timezone
from typing import Generator
from uuid import UUID, uuid4

import jwt
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from app.core.config import Settings, get_settings
from app.db.base import Base
from app.db.session import require_db
from app.main import create_app
from app.models.organization import Organization, OrganizationMember, Profile
from app.models.soc import Asset

TEST_JWT_SECRET = "unit-test-supabase-jwt-secret-32-chars-min"
TEST_SUPABASE_URL = "https://unit-test.supabase.co"

ORG_A_ID = UUID("11111111-1111-4111-8111-111111111111")
ORG_B_ID = UUID("22222222-2222-4222-8222-222222222222")

ADMIN_A_ID = UUID("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa1")
ANALYST_A_ID = UUID("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa2")
VIEWER_A_ID = UUID("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa3")
ADMIN_B_ID = UUID("bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbb1")


def _make_token(user_id: UUID, email: str) -> str:
    now = datetime.now(timezone.utc)
    payload = {
        "sub": str(user_id),
        "email": email,
        "aud": "authenticated",
        "iss": f"{TEST_SUPABASE_URL}/auth/v1",
        "exp": int((now + timedelta(minutes=30)).timestamp()),
        "user_metadata": {"full_name": email.split("@")[0]},
    }
    return jwt.encode(payload, TEST_JWT_SECRET, algorithm="HS256")


@pytest.fixture()
def phase5_env() -> Generator[TestClient, None, None]:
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
                Organization(id=ORG_A_ID, name="Sentinel Defense Labs", slug="sentinel-labs"),
                Organization(id=ORG_B_ID, name="Aegis Cloud Corp", slug="aegis-corp"),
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
                Asset(
                    id=uuid4(),
                    organization_id=ORG_A_ID,
                    hostname="test-ubuntu",
                    ip_address="192.0.2.50",
                    os_family="Ubuntu 24.04 LTS",
                    asset_type="server",
                    criticality="high",
                ),
            ]
        )
        db.commit()

    test_settings = Settings(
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

    app = create_app(test_settings)
    app.dependency_overrides[get_settings] = lambda: test_settings
    app.dependency_overrides[require_db] = _override_db

    yield TestClient(app)
    Base.metadata.drop_all(bind=engine)


def test_complete_e2e_synthetic_to_resolution_workflow(phase5_env: TestClient) -> None:
    """Verify: Synthetic event -> Correlation rule -> Alert -> Incident -> Investigation
    -> Simulated containment -> Resolution -> Closed + PIR + Audit history.
    """
    client = phase5_env
    admin_hdr = {"Authorization": f"Bearer {_make_token(ADMIN_A_ID, 'admin@sentinel.test')}"}
    analyst_hdr = {"Authorization": f"Bearer {_make_token(ANALYST_A_ID, 'analyst@sentinel.test')}"}
    viewer_hdr = {"Authorization": f"Bearer {_make_token(VIEWER_A_ID, 'viewer@sentinel.test')}"}

    # 1. Verify baseline 5 correlation rules and 4 defensive playbooks are seeded
    rules_res = client.get("/api/v1/correlation/rules", headers=analyst_hdr)
    assert rules_res.status_code == 200
    rules = rules_res.json()
    rule_types = {r["rule_type"] for r in rules}
    assert rule_types == {
        "failed_auth",
        "repeated_source",
        "file_integrity",
        "high_severity_sensor",
        "endpoint_suspicious",
    }

    pb_res = client.get("/api/v1/playbooks", headers=analyst_hdr)
    assert pb_res.status_code == 200
    pb_keys = {p["playbook_key"] for p in pb_res.json()}
    assert pb_keys == {
        "suspicious_authentication",
        "file_integrity",
        "phishing_indicators",
        "unusual_network_activity",
    }

    # 2. Ingest synthetic security events (failed auth burst + file integrity + high severity)
    synthetic_events = [
        {
            "raw_event_ref": f"SYN-AUTH-{i}",
            "timestamp": f"2026-12-11T10:0{i}:00Z",
            "source": "linux_auth",
            "hostname": "test-ubuntu",
            "source_ip": "192.0.2.10",
            "destination_ip": "192.0.2.50",
            "protocol": "SSH",
            "event_category": "authentication",
            "event_type": "login_failed",
            "severity": "medium",
            "rule_id": "DEMO-AUTH-002",
            "description": f"Failed test login attempt {i}",
        }
        for i in range(1, 5)
    ] + [
        {
            "raw_event_ref": "SYN-FIM-001",
            "timestamp": "2026-12-11T10:05:00Z",
            "source": "wazuh",
            "hostname": "test-ubuntu",
            "source_ip": "192.0.2.50",
            "protocol": "HOST",
            "event_category": "file_integrity",
            "event_type": "file_modified",
            "severity": "high",
            "rule_id": "DEMO-FIM-003",
            "description": "Unexpected /etc/passwd checksum modification",
        }
    ]
    ingest_res = client.post(
        "/api/v1/events/ingest",
        headers=analyst_hdr,
        json={
            "format": "json",
            "content": json.dumps(synthetic_events),
            "ingest_source_type": "synthetic",
        },
    )
    assert ingest_res.status_code == 201
    assert ingest_res.json()["inserted_count"] == 5

    # 3. Verify deduplication & cooldown when evaluating rules repeatedly
    eval_res = client.post(
        "/api/v1/correlation/evaluate",
        headers=analyst_hdr,
        json={"dataset_mode": "synthetic"},
    )
    assert eval_res.status_code == 200
    eval_body = eval_res.json()
    assert eval_body["alerts_created"] == 0
    assert (eval_body["cooldown_suppressed"] + eval_body["alerts_deduplicated"]) >= 2

    # 4. Verify correlated Alerts were created with rule score, linked events, synthetic tag
    alerts_res = client.get("/api/v1/alerts?is_synthetic=true", headers=analyst_hdr)
    assert alerts_res.status_code == 200
    alerts = alerts_res.json()
    assert len(alerts) >= 2
    auth_alert = next(a for a in alerts if a["alert_category"] == "suspicious_authentication")
    assert auth_alert["is_synthetic"] is True
    assert auth_alert["confidence_score"] >= 0.7
    assert len(auth_alert["linked_event_ids"]) == 4

    # Alert detail includes linked security events & auto-created incident
    alert_detail_res = client.get(f"/api/v1/alerts/{auth_alert['id']}", headers=analyst_hdr)
    assert alert_detail_res.status_code == 200
    alert_detail = alert_detail_res.json()
    assert len(alert_detail["linked_events"]) == 4
    assert len(alert_detail["linked_incidents"]) == 1
    incident_id = alert_detail["linked_incidents"][0]["id"]

    # Triage, assign analyst, add note, and verify cross-org assignee rejection
    bad_assign = client.patch(
        f"/api/v1/alerts/{auth_alert['id']}",
        headers=analyst_hdr,
        json={"assigned_to": str(ADMIN_B_ID)},
    )
    assert bad_assign.status_code == 400

    triage_res = client.patch(
        f"/api/v1/alerts/{auth_alert['id']}",
        headers=analyst_hdr,
        json={
            "status": "triaged",
            "assigned_to": str(ANALYST_A_ID),
            "analyst_notes": "Confirmed 4 synthetic brute-force probes from 192.0.2.10.",
        },
    )
    assert triage_res.status_code == 200
    assert triage_res.json()["assigned_to"] == str(ANALYST_A_ID)
    assert triage_res.json()["analyst_notes"] is not None

    # 5. Analyst investigation workflow on auto-created Incident
    inc_detail_res = client.get(f"/api/v1/incidents/{incident_id}", headers=analyst_hdr)
    assert inc_detail_res.status_code == 200
    inc_detail = inc_detail_res.json()
    assert inc_detail["status"] == "new"
    assert len(inc_detail["linked_alerts"]) >= 1
    assert len(inc_detail["evidence_refs"]) >= 1

    # Add investigation note and evidence reference
    note_res = client.post(
        f"/api/v1/incidents/{incident_id}/notes",
        headers=analyst_hdr,
        json={"content": "Verified SSH PAM logs on test-ubuntu.", "is_pinned": True},
    )
    assert note_res.status_code == 201
    assert note_res.json()["is_pinned"] is True

    evd_res = client.post(
        f"/api/v1/incidents/{incident_id}/evidence",
        headers=analyst_hdr,
        json={
            "title": "auth_log_slice.json",
            "artifact_type": "log_bundle",
            "reference": "evidence/sentinel/auth_log_slice.json",
            "sha256_hash": "a" * 64,
            "notes": "Synthetic bundle hash",
        },
    )
    assert evd_res.status_code == 200
    assert len(evd_res.json()["evidence_refs"]) >= 2

    # Transition lifecycle: new -> triaged -> investigating
    assert (
        client.patch(
            f"/api/v1/incidents/{incident_id}",
            headers=analyst_hdr,
            json={"status": "triaged", "assigned_to": str(ANALYST_A_ID)},
        ).status_code
        == 200
    )
    assert (
        client.patch(
            f"/api/v1/incidents/{incident_id}",
            headers=analyst_hdr,
            json={"status": "investigating"},
        ).status_code
        == 200
    )

    # 6. Simulated containment playbook execution (default simulated mode)
    sim_pb_res = client.post(
        f"/api/v1/incidents/{incident_id}/playbooks/suspicious_authentication/execute",
        headers=analyst_hdr,
        json={"target": "192.0.2.10", "execution_mode": "simulated"},
    )
    assert sim_pb_res.status_code == 201
    sim_pb = sim_pb_res.json()
    assert sim_pb["execution_mode"] == "simulated"
    assert sim_pb["status"] == "simulated_completed"
    assert "SIMULATED CONTAINMENT ONLY" in sim_pb["safety_notice"]

    # Human-gated containment proposal: analyst cannot approve, admin approves
    prop_res = client.post(
        f"/api/v1/incidents/{incident_id}/playbooks/suspicious_authentication/execute",
        headers=analyst_hdr,
        json={"target": "192.0.2.10", "execution_mode": "request_approval"},
    )
    assert prop_res.status_code == 201
    prop_id = prop_res.json()["id"]
    assert prop_res.json()["status"] == "pending_approval"

    assert (
        client.post(
            f"/api/v1/incidents/{incident_id}/containment/{prop_id}/approve",
            headers=analyst_hdr,
            json={"approved": True},
        ).status_code
        == 403
    )

    approve_res = client.post(
        f"/api/v1/incidents/{incident_id}/containment/{prop_id}/approve",
        headers=admin_hdr,
        json={"approved": True, "approval_notes": "Approved advisory containment."},
    )
    assert approve_res.status_code == 200
    assert approve_res.json()["status"] == "approved_executed"

    # 7. Resolution, Post-Incident Review & Closed state
    resolve_res = client.patch(
        f"/api/v1/incidents/{incident_id}",
        headers=analyst_hdr,
        json={
            "status": "resolved",
            "resolution_summary": "Simulated lockout verified; credential rotation advised.",
            "root_cause": "Synthetic dictionary probe against SSH daemon.",
            "lessons_learned": "Enforce key-only SSH and fail2ban thresholds.",
            "post_incident_review": "PIR completed cleanly with zero real outage.",
        },
    )
    assert resolve_res.status_code == 200
    assert resolve_res.json()["status"] == "resolved"
    assert resolve_res.json()["resolved_at"] is not None

    close_res = client.patch(
        f"/api/v1/incidents/{incident_id}",
        headers=analyst_hdr,
        json={"status": "closed"},
    )
    assert close_res.status_code == 200
    assert close_res.json()["status"] == "closed"
    assert close_res.json()["closed_at"] is not None

    # Invalid direct transition closed -> resolved must return 400
    bad_trans = client.patch(
        f"/api/v1/incidents/{incident_id}",
        headers=analyst_hdr,
        json={"status": "resolved"},
    )
    assert bad_trans.status_code == 400

    # Verify full timeline & audit history
    final_detail = client.get(f"/api/v1/incidents/{incident_id}", headers=viewer_hdr).json()
    event_types = {entry["event_type"] for entry in final_detail["timeline"]}
    assert "INCIDENT_AUTO_CREATED" in event_types
    assert "NOTE_ADDED" in event_types
    assert "EVIDENCE_ATTACHED" in event_types
    assert "CONTAINMENT_SIMULATED" in event_types
    assert "CONTAINMENT_HUMAN_APPROVED" in event_types
    assert "STATUS_TRANSITION" in event_types
    assert "POST_INCIDENT_REVIEW_UPDATED" in event_types
    assert len(final_detail["audit_history"]) >= 5

    # Verify metrics endpoint reflects simulated containments & closed incident
    metrics_res = client.get("/api/v1/incidents/metrics", headers=viewer_hdr)
    assert metrics_res.status_code == 200
    assert metrics_res.json()["by_status"]["closed"] >= 1
    assert metrics_res.json()["simulated_containments_count"] >= 1


def test_rule_versioning_manual_incident_false_positive_and_isolation(
    phase5_env: TestClient,
) -> None:
    """Verify rule versioning, custom rule creation, false positive marking, manual escalation,
    and strict organization boundary enforcement.
    """
    client = phase5_env
    analyst_hdr = {"Authorization": f"Bearer {_make_token(ANALYST_A_ID, 'analyst@sentinel.test')}"}
    admin_b_hdr = {"Authorization": f"Bearer {_make_token(ADMIN_B_ID, 'admin@aegis.test')}"}

    # Create a custom rule (version 1) and update threshold (bumps to version 2)
    create_rule = client.post(
        "/api/v1/correlation/rules",
        headers=analyst_hdr,
        json={
            "name": "Custom Endpoint Telemetry Burst",
            "rule_type": "endpoint_suspicious",
            "threshold": 2,
            "time_window_seconds": 300,
            "cooldown_seconds": 60,
            "severity": "medium",
            "is_enabled": True,
            "auto_create_incident": False,
        },
    )
    assert create_rule.status_code == 201
    rule = create_rule.json()
    assert rule["version"] == 1

    update_rule = client.patch(
        f"/api/v1/correlation/rules/{rule['id']}",
        headers=analyst_hdr,
        json={"threshold": 4, "severity": "high"},
    )
    assert update_rule.status_code == 200
    assert update_rule.json()["version"] == 2
    assert update_rule.json()["threshold"] == 4

    # Ingest repeated source events to trigger an alert without auto-incident
    burst = [
        {
            "raw_event_ref": f"BURST-{i}",
            "timestamp": f"2026-12-11T11:0{i}:00Z",
            "source": "snort",
            "hostname": "test-ubuntu",
            "source_ip": "198.51.100.25",
            "destination_ip": "192.0.2.50",
            "protocol": "TCP",
            "event_category": "network_scan",
            "event_type": "port_sweep",
            "severity": "low",
            "description": "Low severity test sweep",
        }
        for i in range(1, 6)
    ]
    assert (
        client.post(
            "/api/v1/events/ingest",
            headers=analyst_hdr,
            json={
                "format": "json",
                "content": json.dumps(burst),
                "ingest_source_type": "synthetic",
            },
        ).status_code
        == 201
    )

    alerts = client.get(
        "/api/v1/alerts?category=repeated_source_activity", headers=analyst_hdr
    ).json()
    assert len(alerts) == 1
    alert_id = alerts[0]["id"]

    # Mark false positive then clear and manually escalate to an incident
    fp_res = client.patch(
        f"/api/v1/alerts/{alert_id}",
        headers=analyst_hdr,
        json={
            "is_false_positive": True,
            "false_positive_reason": "Approved vulnerability lab scanner",
        },
    )
    assert fp_res.status_code == 200
    assert fp_res.json()["status"] == "false_positive"
    assert fp_res.json()["is_false_positive"] is True

    esc_res = client.post(
        f"/api/v1/alerts/{alert_id}/escalate-incident",
        headers=analyst_hdr,
        json={"severity": "medium", "title": "Manual Escalation Verification Case"},
    )
    assert esc_res.status_code == 201
    inc_id = esc_res.json()["id"]
    assert esc_res.json()["status"] == "new"

    # Org B Admin cannot read/modify Org A rule, alert, or incident
    assert client.get(f"/api/v1/alerts/{alert_id}", headers=admin_b_hdr).status_code == 404
    assert client.get(f"/api/v1/incidents/{inc_id}", headers=admin_b_hdr).status_code == 404
    assert (
        client.patch(
            f"/api/v1/correlation/rules/{rule['id']}",
            headers=admin_b_hdr,
            json={"is_enabled": False},
        ).status_code
        == 404
    )


def test_manual_incident_creation_metadata_notes_audit_and_rbac(
    phase5_env: TestClient,
) -> None:
    """Verify rich manual incident creation, initial note/timeline/audit, and Viewer 403."""
    client = phase5_env
    analyst_hdr = {"Authorization": f"Bearer {_make_token(ANALYST_A_ID, 'analyst@sentinel.test')}"}
    viewer_hdr = {"Authorization": f"Bearer {_make_token(VIEWER_A_ID, 'viewer@sentinel.test')}"}

    # Viewer cannot create incidents (403)
    denied = client.post(
        "/api/v1/incidents",
        headers=viewer_hdr,
        json={"title": "Unauthorized Viewer Case", "severity": "low"},
    )
    assert denied.status_code == 403

    # Validation rejects too-short title (422)
    invalid = client.post(
        "/api/v1/incidents",
        headers=analyst_hdr,
        json={"title": "ab", "severity": "high"},
    )
    assert invalid.status_code == 422

    # Authorized SOC Analyst creates incident with full metadata & initial notes
    created = client.post(
        "/api/v1/incidents",
        headers=analyst_hdr,
        json={
            "title": "Suspicious SSH Key Modification",
            "summary": "Unexpected authorized_keys change detected on lab endpoint.",
            "severity": "critical",
            "category": "File Integrity",
            "affected_asset": "test-ubuntu (192.0.2.10)",
            "detection_source": "Wazuh SIEM",
            "investigation_notes": "Verify sudoers and recent SSH sessions.",
            "tags": ["ssh", "fim", "  ", "lab"],
        },
    )
    assert created.status_code == 201
    inc = created.json()
    assert inc["status"] == "new"
    assert inc["case_number"].startswith("INC-")
    assert inc["severity"] == "critical"

    detail = client.get(f"/api/v1/incidents/{inc['id']}", headers=analyst_hdr)
    assert detail.status_code == 200
    body = detail.json()
    assert any(
        entry["event_type"] == "INCIDENT_CREATED"
        and entry["metadata"].get("category") == "File Integrity"
        and entry["metadata"].get("affected_asset") == "test-ubuntu (192.0.2.10)"
        and entry["metadata"].get("detection_source") == "Wazuh SIEM"
        and entry["metadata"].get("tags") == ["ssh", "fim", "lab"]
        for entry in body["timeline"]
    )
    assert any(
        "Verify sudoers" in note["content"] and note["is_pinned"] for note in body["notes"]
    )
    assert any(a["action"] == "INCIDENT_CREATED" for a in body["audit_history"])
