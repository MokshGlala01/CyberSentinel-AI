"""Phase 11 tests: Full E2E lifecycle, security hardening, and cross-org isolation matrix."""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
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
from app.services.automation_service import _dispatch_n8n_webhook
from app.services.report_center_service import _render_pdf, _sanitize_csv_cell

TEST_JWT_SECRET = "phase11-unit-test-supabase-jwt-secret-min-32"
TEST_SUPABASE_URL = "https://unit-test.supabase.co"
TEST_WEBHOOK_SECRET = "phase11-n8n-webhook-secret"

ORG_A_ID = UUID("11111111-1111-4111-8111-111111111111")
ORG_B_ID = UUID("22222222-2222-4222-8222-222222222222")
ADMIN_A_ID = UUID("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa1")
ANALYST_A_ID = UUID("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa2")
ADMIN_B_ID = UUID("bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbb1")


def _make_token(user_id: UUID, email: str) -> str:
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
def phase11_env(tmp_path: Path) -> Generator[tuple[TestClient, Settings], None, None]:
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
                    organization_id=ORG_B_ID,
                    user_id=ADMIN_B_ID,
                    role="administrator",
                ),
            ]
        )
        db.commit()

    settings = Settings(
        DATABASE_URL=None,
        SUPABASE_URL=TEST_SUPABASE_URL,
        SUPABASE_JWT_SECRET=TEST_JWT_SECRET,
        SUPABASE_SECRET_KEY=None,
        EVIDENCE_LOCAL_VAULT_DIR=str(tmp_path / "vault"),
        GEMINI_API_KEY="your_gemini_api_key",
        N8N_WEBHOOK_BASE_URL=None,
        N8N_WEBHOOK_SECRET=TEST_WEBHOOK_SECRET,
        CORS_ORIGINS=["http://localhost:3000"],
        TRUST_PROXY_HEADERS=False,
    )
    app = create_app(settings)

    def _override_db() -> Generator[Session, None, None]:
        db = TestingSessionLocal()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[require_db] = _override_db
    app.dependency_overrides[get_settings] = lambda: settings

    with TestClient(app) as client:
        yield client, settings


def test_full_e2e_lifecycle_and_cross_org_isolation(phase11_env) -> None:
    """E2E: Import synthetic logs -> Correlate -> Alert -> Incident -> Upload evidence ->
    Verify integrity -> Resolve incident -> Generate report -> Verify cross-org denial.
    """
    client, _ = phase11_env
    analyst_a = {"Authorization": f"Bearer {_make_token(ANALYST_A_ID, 'analyst@sentinel.test')}"}
    admin_b = {"Authorization": f"Bearer {_make_token(ADMIN_B_ID, 'admin@aegis.test')}"}

    # 1. Import synthetic logs including XML-special chars & CSV formula-like text
    synthetic_logs = [
        {
            "raw_event_ref": f"P11-AUTH-{i}",
            "timestamp": f"2026-12-21T10:0{i}:00Z",
            "source": "linux_auth",
            "hostname": "lab-e2e-host",
            "source_ip": "192.0.2.44",
            "destination_ip": "192.0.2.10",
            "protocol": "SSH",
            "event_category": "authentication",
            "event_type": "login_failed",
            "severity": "medium",
            "rule_id": "P11-RULE-AUTH",
            "description": f"=CMD|test <script> & failed login {i}",
        }
        for i in range(1, 5)
    ]
    ingest_res = client.post(
        "/api/v1/events/ingest",
        headers=analyst_a,
        json={
            "format": "json",
            "content": json.dumps(synthetic_logs),
            "ingest_source_type": "synthetic",
        },
    )
    assert ingest_res.status_code == 201
    assert ingest_res.json()["inserted_count"] == 4

    # 2. Verify correlated alert & auto-created incident exist
    alerts = client.get("/api/v1/alerts?is_synthetic=true", headers=analyst_a).json()
    assert len(alerts) >= 1
    alert_id = alerts[0]["id"]
    detail = client.get(f"/api/v1/alerts/{alert_id}", headers=analyst_a).json()
    assert len(detail["linked_incidents"]) >= 1
    incident_id = detail["linked_incidents"][0]["id"]

    # 3. Create forensic case & upload evidence (verifying SHA-256 & chain of custody)
    case_res = client.post(
        "/api/v1/forensics/cases",
        headers=analyst_a,
        json={
            "incident_id": incident_id,
            "title": "Phase 11 E2E Integrity Case",
            "priority": "high",
        },
    )
    assert case_res.status_code == 201
    case_id = case_res.json()["id"]

    raw_evidence = b"phase11 synthetic auth evidence log"
    up_res = client.post(
        f"/api/v1/forensics/cases/{case_id}/evidence",
        headers=analyst_a,
        files={"file": ("e2e_auth.log", raw_evidence, "text/plain")},
    )
    assert up_res.status_code == 201
    ev_id = up_res.json()["id"]
    assert up_res.json()["sha256_hash"] == hashlib.sha256(raw_evidence).hexdigest()

    # Path traversal upload rejected
    bad_up = client.post(
        f"/api/v1/forensics/cases/{case_id}/evidence",
        headers=analyst_a,
        files={"file": ("../../etc/passwd", b"x", "text/plain")},
    )
    assert bad_up.status_code == 400

    # Verify evidence integrity & chain of custody
    ver_res = client.post(f"/api/v1/evidence/{ev_id}/verify", headers=analyst_a)
    assert ver_res.status_code == 200
    assert ver_res.json()["integrity_status"] == "verified"
    assert ver_res.json()["custody_chain_valid"] is True

    # 4. Walk incident lifecycle to Resolved
    for next_status in ("triaged", "investigating", "containment_proposed", "resolved"):
        patch_res = client.patch(
            f"/api/v1/incidents/{incident_id}",
            headers=analyst_a,
            json={"status": next_status},
        )
        assert patch_res.status_code == 200
        assert patch_res.json()["status"] == next_status

    # 5. Generate PDF & CSV reports + verify hardened download headers
    pdf_res = client.post(
        "/api/v1/reports/generate",
        headers=analyst_a,
        json={"report_type": "incident_response", "format": "pdf", "dataset_mode": "demo"},
    )
    assert pdf_res.status_code == 201
    pdf_dl = client.get(pdf_res.json()["signed_url"])
    assert pdf_dl.status_code == 200
    assert pdf_dl.content[:4] == b"%PDF"
    assert pdf_dl.headers.get("x-content-type-options") == "nosniff"
    assert pdf_dl.headers.get("cache-control") == "no-store"

    # Tampered report download token rejected
    bad_dl = client.get(f"/api/v1/reports/{pdf_res.json()['id']}/download?token=9999999999.dead")
    assert bad_dl.status_code == 403

    # 6. Cross-organization isolation matrix (Org B blocked from ALL Org A resources)
    assert client.get(f"/api/v1/alerts/{alert_id}", headers=admin_b).status_code == 404
    assert client.get(f"/api/v1/incidents/{incident_id}", headers=admin_b).status_code == 404
    assert client.get(f"/api/v1/forensics/cases/{case_id}", headers=admin_b).status_code == 404
    assert client.get(f"/api/v1/evidence/{ev_id}", headers=admin_b).status_code == 404
    assert (
        client.get(f"/api/v1/reports/{pdf_res.json()['id']}/preview", headers=admin_b).status_code
        == 404
    )
    assert client.get("/api/v1/events", headers=admin_b).json()["total"] == 0
    assert client.get("/api/v1/reports", headers=admin_b).json() == []


def test_security_headers_cors_ssrf_and_output_encoding(phase11_env) -> None:
    client, _ = phase11_env

    # Security headers attached on API responses
    health = client.get("/api/v1/health")
    assert health.status_code == 200
    assert health.headers.get("x-content-type-options") == "nosniff"
    assert health.headers.get("x-frame-options") == "DENY"
    assert health.headers.get("referrer-policy") == "strict-origin-when-cross-origin"
    assert health.headers.get("cross-origin-opener-policy") == "same-origin"

    # Disallowed CORS origin does not receive Allow-Origin echo
    bad_cors = client.get("/api/v1/health", headers={"Origin": "https://evil.example"})
    assert bad_cors.headers.get("access-control-allow-origin") is None

    # CSV formula injection neutralization
    assert _sanitize_csv_cell("=SUM(A1:A2)") == "'=SUM(A1:A2)"
    assert _sanitize_csv_cell("+cmd|' /C calc'!A0") == "'+cmd|' /C calc'!A0"
    assert _sanitize_csv_cell("@SUM(1+1)") == "'@SUM(1+1)"
    assert _sanitize_csv_cell("normal value") == "normal value"

    # ReportLab PDF escaping handles untrusted XML/HTML strings cleanly
    pdf_bytes = _render_pdf(
        {
            "report_code": "RPT-SEC-TEST",
            "title": "Security <script> & Test",
            "generated_at": "2026-12-21T00:00:00Z",
            "analyst": "Analyst <admin>",
            "dataset_banner": "DEMO & TEST",
            "executive_summary": "Summary with <b>tags</b> & symbols",
            "severity_counts": {"critical": 1, "high": 0, "medium": 0, "low": 0, "info": 0},
            "findings": [
                {
                    "id": "F<1>",
                    "title": "<img src=x onerror=1> & crash",
                    "severity": "CRITICAL",
                    "status": "OPEN",
                    "detail": "a < b & c > d",
                }
            ],
            "evidence_references": ["file_<1>&.log"],
            "recommendations": ["Patch & harden <host>"],
            "limitations": "Academic prototype & test.",
            "conclusion": "Done.",
        }
    )
    assert pdf_bytes[:4] == b"%PDF"

    # SSRF guard blocks link-local cloud metadata / bad scheme / embedded creds on n8n URL
    for bad_url in (
        "http://169.254.169.254/latest/meta-data",
        "file:///etc/passwd",
        "http://user:pass@localhost:5678/webhook",
    ):
        status_str, _, _, _, err = _dispatch_n8n_webhook(
            Settings(N8N_WEBHOOK_BASE_URL=bad_url, N8N_WEBHOOK_SECRET="sec"),
            event_type="critical_alert",
            payload_bytes=b"{}",
            idempotency_key="ssrf-check",
        )
        assert status_str == "failed"
        assert err is not None
