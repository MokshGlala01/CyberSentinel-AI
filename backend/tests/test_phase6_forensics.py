"""Phase 6 automated tests: digital forensics cases, evidence security, custody, and PDF reports."""

import hashlib
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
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
from app.models.soc import ChainOfCustody, EvidenceFile, Incident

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
def phase6_env(
    tmp_path: Path,
) -> Generator[tuple[TestClient, sessionmaker[Session], dict[str, UUID], Path], None, None]:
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
                    full_name="Examiner A",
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
            ]
        )
        inc_a = Incident(
            id=uuid4(),
            organization_id=ORG_A_ID,
            case_number="INC-2026-0901",
            title="Compromised SSH Bastion Investigation",
            summary="Linked incident for Phase 6 forensics workflow",
            severity="critical",
            status="investigating",
            is_synthetic=True,
        )
        db.add(inc_a)
        db.commit()
        ids = {"incident_a_id": inc_a.id}

    vault_dir = tmp_path / "vault"
    test_settings = Settings(
        SUPABASE_URL=TEST_SUPABASE_URL,
        SUPABASE_JWT_SECRET=TEST_JWT_SECRET,
        RATE_LIMIT_ENABLED=False,
        MAX_EVIDENCE_FILE_BYTES=2048,
        EVIDENCE_LOCAL_VAULT_DIR=str(vault_dir),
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

    yield TestClient(app), TestingSessionLocal, ids, vault_dir
    Base.metadata.drop_all(bind=engine)


def test_forensic_case_valid_upload_custody_tamper_and_pdf_report(phase6_env) -> None:
    client, SessionLocal, ids, vault_dir = phase6_env
    analyst_hdr = {"Authorization": f"Bearer {_make_token(ANALYST_A_ID, 'analyst@sentinel.test')}"}
    viewer_hdr = {"Authorization": f"Bearer {_make_token(VIEWER_A_ID, 'viewer@sentinel.test')}"}
    admin_b_hdr = {"Authorization": f"Bearer {_make_token(ADMIN_B_ID, 'admin@aegis.test')}"}

    # 1. Create forensic investigation case associated with security incident
    case_res = client.post(
        "/api/v1/forensics/cases",
        headers=analyst_hdr,
        json={
            "incident_id": str(ids["incident_a_id"]),
            "title": "Bastion Volatile & Auth Telemetry Examination",
            "summary": "Collect auth log bundles and verify SHA-256 chain of custody.",
            "priority": "high",
            "findings": "Synthetic SSH dictionary brute-force evidence correlated.",
            "recommendations": "Rotate SSH keys and enforce MFA.",
        },
    )
    assert case_res.status_code == 201
    case_data = case_res.json()
    case_id = case_data["id"]
    assert case_data["case_number"].startswith("FOR-")
    assert case_data["priority"] == "high"
    assert case_data["incident_id"] == str(ids["incident_a_id"])

    # 2. Upload valid JSON log bundle & verify backend SHA-256, MIME, metadata & random storage key
    sample_payload = json.dumps(
        [{"raw_event_ref": "DEMO-001", "source": "linux_auth", "severity": "medium"}]
    ).encode("utf-8")
    expected_sha = hashlib.sha256(sample_payload).hexdigest()

    up_res = client.post(
        f"/api/v1/forensics/cases/{case_id}/evidence",
        headers=analyst_hdr,
        files={"file": ("auth_telemetry.json", sample_payload, "application/json")},
        data={"notes": "Acquired read-only copy from synthetic host"},
    )
    assert up_res.status_code == 201
    ev = up_res.json()
    ev_id = ev["id"]
    assert ev["original_filename"] == "auth_telemetry.json"
    assert ev["sha256_hash"] == expected_sha
    assert ev["mime_type"] == "application/json"
    assert ev["file_size_bytes"] == len(sample_payload)
    assert ev["integrity_status"] == "verified"
    assert ev["category"] == "log_archive"
    # Storage location must use randomized UUID path, NOT raw filename
    assert "auth_telemetry.json" not in ev["storage_location"]

    # 3. Verify detail view logs access history & deterministic custody chain
    det_res = client.get(f"/api/v1/evidence/{ev_id}", headers=analyst_hdr)
    assert det_res.status_code == 200
    det = det_res.json()
    assert det["custody_chain_valid"] is True
    assert len(det["chain_of_custody"]) == 1
    assert det["chain_of_custody"][0]["previous_hash"] == "0" * 64
    assert det["metadata"]["json_records_count"] == 1
    assert det["metadata"]["ai_external_transfer"] is False
    assert any(a["access_type"] == "viewed_metadata" for a in det["access_history"])

    # 4. Append custody transfer & request expiring signed URL
    coc_res = client.post(
        f"/api/v1/evidence/{ev_id}/custody",
        headers=analyst_hdr,
        json={"action": "transferred", "notes": "Transferred to offline forensic reviewer."},
    )
    assert coc_res.status_code == 201
    assert coc_res.json()["previous_hash"] == det["chain_of_custody"][0]["current_hash"]

    sig_res = client.post(f"/api/v1/evidence/{ev_id}/signed-url", headers=viewer_hdr)
    assert sig_res.status_code == 200
    signed_url = sig_res.json()["signed_url"]
    assert "token=" in signed_url

    dl_res = client.get(signed_url, headers=viewer_hdr)
    assert dl_res.status_code == 200
    assert dl_res.content == sample_payload
    assert dl_res.headers["x-content-type-options"] == "nosniff"

    # Tampered token rejected cleanly
    assert (
        client.get(f"/api/v1/evidence/{ev_id}/download?token=9999999999.bad", headers=viewer_hdr)
        .status_code
        == 403
    )

    # 5. Recompute integrity check cleanly BEFORE modification
    ver_ok = client.post(f"/api/v1/evidence/{ev_id}/verify", headers=analyst_hdr)
    assert ver_ok.status_code == 200
    assert ver_ok.json()["integrity_status"] == "verified"
    assert ver_ok.json()["hash_matched"] is True
    assert ver_ok.json()["custody_chain_valid"] is True

    # 6. Add forensic note & reconstruct timeline
    note_res = client.post(
        f"/api/v1/forensics/cases/{case_id}/notes",
        headers=analyst_hdr,
        json={"content": "Verified SSH session hashes match baseline.", "is_pinned": True},
    )
    assert note_res.status_code == 201

    tl_res = client.post(
        f"/api/v1/forensics/cases/{case_id}/reconstruct-timeline",
        headers=analyst_hdr,
    )
    assert tl_res.status_code == 200
    assert len(tl_res.json()) >= 3

    # 7. Generate ReportLab PDF forensic report & download PDF
    rep_res = client.post(f"/api/v1/forensics/cases/{case_id}/report", headers=analyst_hdr)
    assert rep_res.status_code == 201
    rep = rep_res.json()
    assert "does not guarantee legal admissibility" in rep["academic_disclaimer"]

    pdf_dl = client.get(rep["download_endpoint"], headers=viewer_hdr)
    assert pdf_dl.status_code == 200
    assert pdf_dl.headers["content-type"] == "application/pdf"
    assert pdf_dl.content.startswith(b"%PDF-")

    # 8. Simulate modified/tampered evidence bytes on storage -> detect SHA-256 mismatch
    with SessionLocal() as db:
        ev_row = db.scalar(select(EvidenceFile).where(EvidenceFile.id == UUID(ev_id)))
        assert ev_row is not None
        stored_file = vault_dir / "evidence" / ev_row.storage_path
        stored_file.write_bytes(b'{"tampered": true}')

    ver_bad = client.post(f"/api/v1/evidence/{ev_id}/verify", headers=analyst_hdr)
    assert ver_bad.status_code == 200
    ver_bad_json = ver_bad.json()
    assert ver_bad_json["integrity_status"] == "mismatch"
    assert ver_bad_json["hash_matched"] is False
    assert ver_bad_json["recomputed_sha256"] != expected_sha

    # Also test custody-chain tamper detection
    with SessionLocal() as db:
        coc_first = db.scalar(
            select(ChainOfCustody)
            .where(ChainOfCustody.evidence_file_id == UUID(ev_id))
            .order_by(ChainOfCustody.recorded_at.asc())
        )
        assert coc_first is not None
        coc_first.notes = "TAMPERED_NOTE"
        db.add(coc_first)
        db.commit()

    det_tampered = client.get(f"/api/v1/evidence/{ev_id}", headers=analyst_hdr).json()
    assert det_tampered["custody_chain_valid"] is False
    assert len(det_tampered["custody_chain_issues"]) >= 1

    # Org B Admin cannot access Org A forensic case, evidence, or reports
    assert client.get(f"/api/v1/forensics/cases/{case_id}", headers=admin_b_hdr).status_code == 404
    assert client.get(f"/api/v1/evidence/{ev_id}", headers=admin_b_hdr).status_code == 404
    assert client.get(rep["download_endpoint"], headers=admin_b_hdr).status_code == 404


def test_evidence_security_invalid_files_and_rbac(phase6_env) -> None:
    client, _, ids, _ = phase6_env
    analyst_hdr = {"Authorization": f"Bearer {_make_token(ANALYST_A_ID, 'analyst@sentinel.test')}"}
    viewer_hdr = {"Authorization": f"Bearer {_make_token(VIEWER_A_ID, 'viewer@sentinel.test')}"}

    case_id = client.post(
        "/api/v1/forensics/cases",
        headers=analyst_hdr,
        json={"incident_id": str(ids["incident_a_id"]), "title": "Security Validation Case"},
    ).json()["id"]

    # Viewer cannot create cases, upload evidence, verify integrity, or generate reports
    assert (
        client.post(
            "/api/v1/forensics/cases",
            headers=viewer_hdr,
            json={"incident_id": str(ids["incident_a_id"]), "title": "Blocked Viewer Case"},
        ).status_code
        == 403
    )
    assert (
        client.post(
            "/api/v1/evidence/upload",
            headers=viewer_hdr,
            files={"file": ("viewer.log", b"log line", "text/plain")},
            data={"case_id": case_id},
        ).status_code
        == 403
    )
    assert (
        client.post(f"/api/v1/forensics/cases/{case_id}/report", headers=viewer_hdr).status_code
        == 403
    )

    # Disallowed executable / script files must be rejected (400)
    for bad_name, content in [
        ("malware.exe", b"MZ\x90\x00"),
        ("payload.ps1", b"Write-Host 'bad'"),
        ("exploit.bat", b"@echo off"),
    ]:
        res = client.post(
            "/api/v1/evidence/upload",
            headers=analyst_hdr,
            files={"file": (bad_name, content, "application/octet-stream")},
            data={"case_id": case_id},
        )
        assert res.status_code == 400

    # Path traversal in filename rejected (400)
    res_trav = client.post(
        "/api/v1/evidence/upload",
        headers=analyst_hdr,
        files={"file": ("../../etc/passwd.txt", b"root:x:0:0", "text/plain")},
        data={"case_id": case_id},
    )
    assert res_trav.status_code == 400

    # Empty file rejected (400)
    res_empty = client.post(
        "/api/v1/evidence/upload",
        headers=analyst_hdr,
        files={"file": ("empty.log", b"", "text/plain")},
        data={"case_id": case_id},
    )
    assert res_empty.status_code == 400

    # Oversize file (> 2048 bytes in test settings) rejected (413)
    res_big = client.post(
        "/api/v1/evidence/upload",
        headers=analyst_hdr,
        files={"file": ("oversize.log", b"A" * 4096, "text/plain")},
        data={"case_id": case_id},
    )
    assert res_big.status_code == 413
