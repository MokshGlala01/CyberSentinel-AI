"""Phase 9 tests: CTI adapters, caching, rate limits, asset authorization, and Nmap/ZAP imports."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Generator
from uuid import UUID, uuid4

import httpx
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
def phase9_env(
    tmp_path: Path,
) -> Generator[tuple[TestClient, sessionmaker[Session], Path], None, None]:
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
            ]
        )
        db.commit()

    vault_dir = tmp_path / "vault"
    test_settings = Settings(
        SUPABASE_URL=TEST_SUPABASE_URL,
        SUPABASE_JWT_SECRET=TEST_JWT_SECRET,
        RATE_LIMIT_ENABLED=False,
        EVIDENCE_LOCAL_VAULT_DIR=str(vault_dir),
        VIRUSTOTAL_API_KEY="test-vt-key",
        ABUSEIPDB_API_KEY="test-abuse-key",
        NVD_API_KEY="test-nvd-key",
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

    yield TestClient(app), TestingSessionLocal, vault_dir
    Base.metadata.drop_all(bind=engine)


def test_cti_validation_missing_keys_caching_and_rate_limits(
    phase9_env, monkeypatch: pytest.MonkeyPatch
) -> None:
    client, _, _ = phase9_env
    analyst_hdr = {"Authorization": f"Bearer {_make_token(ANALYST_A_ID, 'analyst@sentinel.test')}"}
    viewer_hdr = {"Authorization": f"Bearer {_make_token(VIEWER_A_ID, 'viewer@sentinel.test')}"}
    admin_b_hdr = {"Authorization": f"Bearer {_make_token(ADMIN_B_ID, 'admin@aegis.test')}"}

    # Viewer blocked from triggering external CTI queries
    assert (
        client.post(
            "/api/v1/cti/lookup",
            headers=viewer_hdr,
            json={"indicator_value": "198.51.100.44", "indicator_type": "ipv4"},
        ).status_code
        == 403
    )

    # Malformed inputs rejected (422)
    for bad_payload in [
        {"indicator_value": "not-an-ip", "indicator_type": "ipv4"},
        {"indicator_value": "http://bad.com/path", "indicator_type": "domain"},
        {"indicator_value": "short-hash", "indicator_type": "sha256"},
        {"indicator_value": "CVE-999", "indicator_type": "cve"},
    ]:
        assert (
            client.post("/api/v1/cti/lookup", headers=analyst_hdr, json=bad_payload).status_code
            == 422
        )

    call_counts = {"vt": 0, "abuse": 0, "nvd": 0}
    return_rate_limit = {"vt": False}

    def _mock_cti(request: httpx.Request) -> httpx.Response:
        host = request.url.host
        if host == "www.virustotal.com":
            call_counts["vt"] += 1
            if return_rate_limit["vt"]:
                return httpx.Response(429, headers={"Retry-After": "120"}, json={"error": "rate"})
            return httpx.Response(
                200,
                json={
                    "data": {
                        "attributes": {
                            "last_analysis_stats": {
                                "malicious": 9,
                                "suspicious": 1,
                                "harmless": 50,
                                "undetected": 20,
                            },
                            "reputation": -42,
                            "country": "ZZ",
                            "as_owner": "Example Net",
                        }
                    }
                },
            )
        if host == "api.abuseipdb.com":
            call_counts["abuse"] += 1
            return httpx.Response(
                200,
                json={
                    "data": {
                        "abuseConfidenceScore": 88,
                        "totalReports": 24,
                        "countryCode": "ZZ",
                        "isp": "Example ISP",
                    }
                },
            )
        if host == "services.nvd.nist.gov":
            call_counts["nvd"] += 1
            return httpx.Response(
                200,
                json={
                    "vulnerabilities": [
                        {
                            "cve": {
                                "id": "CVE-2024-6387",
                                "descriptions": [
                                    {"lang": "en", "value": "OpenSSH regreSSHion RCE."}
                                ],
                                "metrics": {
                                    "cvssMetricV31": [
                                        {
                                            "cvssData": {"baseScore": 8.1},
                                            "baseSeverity": "HIGH",
                                        }
                                    ]
                                },
                            }
                        }
                    ]
                },
            )
        return httpx.Response(404)

    transport = httpx.MockTransport(_mock_cti)
    monkeypatch.setattr(
        "app.services.cti_service.create_cti_httpx_client",
        lambda timeout=10.0: httpx.Client(transport=transport, timeout=timeout),
    )

    # First lookup hits external providers & saves IOC
    res1 = client.post(
        "/api/v1/cti/lookup",
        headers=analyst_hdr,
        json={
            "indicator_value": "198.51.100.44",
            "indicator_type": "ipv4",
            "save_as_ioc": True,
            "category": "scanner_ip",
        },
    )
    assert res1.status_code == 200
    body1 = res1.json()
    assert body1["saved_ioc_id"] is not None
    assert call_counts["vt"] == 1
    assert call_counts["abuse"] == 1
    assert all(not item["from_cache"] for item in body1["results"])

    # Repeat lookup within TTL returns cached results without calling external providers
    res2 = client.post(
        "/api/v1/cti/lookup",
        headers=analyst_hdr,
        json={"indicator_value": "198.51.100.44", "indicator_type": "ipv4"},
    )
    assert res2.status_code == 200
    assert call_counts["vt"] == 1
    assert all(item["from_cache"] for item in res2.json()["results"])

    # force_refresh + rate-limit triggers structured rate_limited status (never fabricated!)
    return_rate_limit["vt"] = True
    res3 = client.post(
        "/api/v1/cti/lookup",
        headers=analyst_hdr,
        json={
            "indicator_value": "198.51.100.44",
            "indicator_type": "ipv4",
            "providers": ["virustotal"],
            "force_refresh": True,
        },
    )
    assert res3.status_code == 200
    assert res3.json()["results"][0]["status"] == "rate_limited"
    assert res3.json()["results"][0]["risk_score"] is None

    # Missing API keys -> unconfigured status without fabrication
    unconfigured = Settings(
        _env_file=None,
        SUPABASE_URL=TEST_SUPABASE_URL,
        SUPABASE_JWT_SECRET=TEST_JWT_SECRET,
        RATE_LIMIT_ENABLED=False,
        VIRUSTOTAL_API_KEY=None,
        ABUSEIPDB_API_KEY=None,
        NVD_API_KEY=None,
    )
    client.app.dependency_overrides[get_settings] = lambda: unconfigured
    res_unconf = client.post(
        "/api/v1/cti/lookup",
        headers=analyst_hdr,
        json={
            "indicator_value": "malicious.example.org",
            "indicator_type": "domain",
            "providers": ["virustotal"],
        },
    )
    assert res_unconf.status_code == 200
    assert res_unconf.json()["results"][0]["status"] == "unconfigured"
    assert res_unconf.json()["results"][0]["risk_score"] is None

    # NVD CVE search, MITRE matrix, IOC list & cross-org isolation
    cve_res = client.get("/api/v1/cti/cves?q=CVE-2024-6387", headers=viewer_hdr)
    assert cve_res.status_code == 200
    assert cve_res.json()["items"][0]["cvss_score"] == 8.1

    mitre_res = client.get("/api/v1/cti/mitre", headers=viewer_hdr)
    assert mitre_res.status_code == 200
    assert any(
        t["technique_id"] == "T1046" and t["linked_iocs_count"] >= 1 for t in mitre_res.json()
    )

    assert client.get("/api/v1/cti/iocs", headers=admin_b_hdr).json() == []


def test_authorized_assessment_workflow_imports_and_pdf_report(
    phase9_env, monkeypatch: pytest.MonkeyPatch
) -> None:
    client, _, _ = phase9_env
    admin_hdr = {"Authorization": f"Bearer {_make_token(ADMIN_A_ID, 'admin@sentinel.test')}"}
    analyst_hdr = {"Authorization": f"Bearer {_make_token(ANALYST_A_ID, 'analyst@sentinel.test')}"}
    viewer_hdr = {"Authorization": f"Bearer {_make_token(VIEWER_A_ID, 'viewer@sentinel.test')}"}

    # Public URL rejected on asset creation
    assert (
        client.post(
            "/api/v1/assets",
            headers=admin_hdr,
            json={
                "hostname": "public-host",
                "ip_address": "8.8.8.8",
                "target_url": "https://example.com",
            },
        ).status_code
        == 403
    )

    # Create valid private lab asset (unauthorized initially)
    asset_res = client.post(
        "/api/v1/assets",
        headers=admin_hdr,
        json={
            "hostname": "lab-web-dmz-01",
            "ip_address": "192.168.56.25",
            "os_family": "Ubuntu 24.04",
            "asset_type": "web_app",
            "criticality": "high",
            "target_url": "https://192.168.56.25:8443",
        },
    )
    assert asset_res.status_code == 201
    asset_id = asset_res.json()["id"]

    # Requesting scan before ownership confirmation fails with 403
    assert (
        client.post(
            "/api/v1/assessment/scans/request",
            headers=analyst_hdr,
            json={"asset_id": asset_id, "tool": "header_inspect"},
        ).status_code
        == 403
    )

    # Admin confirms ownership & assessment authorization
    auth_res = client.post(
        f"/api/v1/assessment/assets/{asset_id}/authorize",
        headers=admin_hdr,
        json={
            "ownership_confirmed": True,
            "authorization_confirmed": True,
            "target_url": "https://192.168.56.25:8443",
            "authorization_notes": "Academic VirtualBox lab VM ownership confirmed.",
        },
    )
    assert auth_res.status_code == 200
    assert auth_res.json()["authorization_confirmed"] is True

    # Request scan -> executing before approval blocked (403)
    req_res = client.post(
        "/api/v1/assessment/scans/request",
        headers=analyst_hdr,
        json={"asset_id": asset_id, "tool": "header_inspect"},
    )
    assert req_res.status_code == 201
    scan_id = req_res.json()["id"]

    assert (
        client.post(f"/api/v1/assessment/scans/{scan_id}/execute", headers=analyst_hdr).status_code
        == 403
    )

    # Analyst cannot approve their own scan (403); Admin approves (200)
    assert (
        client.post(
            f"/api/v1/assessment/scans/{scan_id}/approve",
            headers=analyst_hdr,
            json={"decision": "approved"},
        ).status_code
        == 403
    )
    assert (
        client.post(
            f"/api/v1/assessment/scans/{scan_id}/approve",
            headers=admin_hdr,
            json={"decision": "approved", "approval_notes": "Safe header audit approved"},
        ).status_code
        == 200
    )

    # Mock safe HTTP header inspection -> missing security headers produce actionable findings
    hdr_transport = httpx.MockTransport(
        lambda req: httpx.Response(200, headers={"Server": "nginx"}, text="ok")
    )
    monkeypatch.setattr(
        "app.services.vuln_service.create_assessment_httpx_client",
        lambda timeout=5.0: httpx.Client(transport=hdr_transport, timeout=timeout),
    )
    exec_res = client.post(f"/api/v1/assessment/scans/{scan_id}/execute", headers=analyst_hdr)
    assert exec_res.status_code == 200
    assert exec_res.json()["status"] == "completed"
    assert exec_res.json()["findings_count"] == 4

    # XXE <!DOCTYPE> blocked on Nmap XML import
    assert (
        client.post(
            "/api/v1/assessment/import/nmap",
            headers=analyst_hdr,
            json={"raw_content": '<!DOCTYPE foo [<!ENTITY xxe "bad">]><nmaprun/>'},
        ).status_code
        == 400
    )

    # Valid Nmap XML & OWASP ZAP JSON imports
    nmap_xml = (
        '<nmaprun scanner="nmap"><host><address addr="192.168.56.25" addrtype="ipv4"/>'
        '<ports><port protocol="tcp" portid="22"><state state="open"/>'
        '<service name="ssh" product="OpenSSH" version="8.9p1"/></port></ports></host></nmaprun>'
    )
    nmap_res = client.post(
        "/api/v1/assessment/import/nmap",
        headers=analyst_hdr,
        json={"asset_id": asset_id, "raw_content": nmap_xml},
    )
    assert nmap_res.status_code == 201
    assert nmap_res.json()["findings_imported"] == 1

    zap_json = (
        '{"site":[{"@name":"https://192.168.56.25:8443","alerts":[{"pluginid":"10038",'
        '"name":"Content Security Policy Header Not Set","riskcode":"2","cweid":"693",'
        '"desc":"CSP missing","solution":"Configure restrictive CSP header."}]}]}'
    )
    zap_res = client.post(
        "/api/v1/assessment/import/zap",
        headers=analyst_hdr,
        json={"asset_id": asset_id, "raw_content": zap_json},
    )
    assert zap_res.status_code == 201
    assert zap_res.json()["findings_imported"] == 1

    # Update remediation status & generate downloadable ReportLab PDF report
    vulns = client.get("/api/v1/assessment/vulnerabilities", headers=viewer_hdr).json()
    assert len(vulns) >= 5
    first_id = vulns[0]["id"]
    upd_res = client.patch(
        f"/api/v1/assessment/vulnerabilities/{first_id}",
        headers=analyst_hdr,
        json={"status": "mitigated", "remediation": "Header enforced on Nginx reverse proxy."},
    )
    assert upd_res.status_code == 200
    assert upd_res.json()["status"] == "mitigated"

    pdf_meta = client.post("/api/v1/assessment/reports/pdf", headers=analyst_hdr)
    assert pdf_meta.status_code == 201
    dl_url = pdf_meta.json()["signed_url"]
    dl_res = client.get(dl_url)
    assert dl_res.status_code == 200
    assert dl_res.headers["content-type"] == "application/pdf"
    assert dl_res.content[:4] == b"%PDF"


def test_create_authorized_asset_persists_authorization_and_blocks_public_ip(
    phase9_env,
) -> None:
    client, _, _ = phase9_env
    admin_hdr = {"Authorization": f"Bearer {_make_token(ADMIN_A_ID, 'admin@sentinel.test')}"}

    # Public IP marked as authorization_confirmed must be rejected
    blocked = client.post(
        "/api/v1/assets",
        headers=admin_hdr,
        json={
            "hostname": "external-server",
            "ip_address": "8.8.4.4",
            "os_family": "Linux",
            "ownership_confirmed": True,
            "authorization_confirmed": True,
            "authorization_notes": "Attempted unauthorized public target",
        },
    )
    assert blocked.status_code == 403

    # Isolated lab asset with full authorization info sets authorized_at immediately
    created = client.post(
        "/api/v1/assets",
        headers=admin_hdr,
        json={
            "hostname": "lab-ubuntu-01",
            "ip_address": "192.168.56.20",
            "os_family": "Ubuntu 24.04 LTS",
            "asset_type": "server",
            "criticality": "high",
            "target_url": "https://192.168.56.20:8443",
            "ownership_confirmed": True,
            "authorization_confirmed": True,
            "authorization_notes": "Owned VirtualBox host-only lab VM; approved by admin.",
        },
    )
    assert created.status_code == 201
    body = created.json()
    assert body["ownership_confirmed"] is True
    assert body["authorization_confirmed"] is True
    assert body["authorized_at"] is not None
    assert body["target_url"] == "https://192.168.56.20:8443"
    assert body["authorization_notes"] == "Owned VirtualBox host-only lab VM; approved by admin."
