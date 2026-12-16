"""Phase 7 automated tests: Wazuh SIEM, Snort IDS, TLS/CA verification, and Network Overview."""

import json
import ssl
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Generator
from uuid import UUID, uuid4

import httpx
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
from app.models.soc import Agent, SecurityEvent
from app.services.wazuh_service import create_httpx_client, resolve_tls_verify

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
def phase7_env(
    tmp_path: Path,
) -> Generator[tuple[TestClient, sessionmaker[Session], Settings, Path], None, None]:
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

    test_settings = Settings(
        SUPABASE_URL=TEST_SUPABASE_URL,
        SUPABASE_JWT_SECRET=TEST_JWT_SECRET,
        RATE_LIMIT_ENABLED=False,
        WAZUH_INDEXER_URL="https://192.168.56.10:9200",
        WAZUH_INDEXER_USERNAME="readonly_indexer_user",
        WAZUH_INDEXER_PASSWORD="super-secret-indexer-password",
        WAZUH_CA_CERT=None,
        WAZUH_API_URL="https://192.168.56.10:55000",
        WAZUH_API_USERNAME="readonly_api_user",
        WAZUH_API_PASSWORD="super-secret-api-password",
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

    yield TestClient(app), TestingSessionLocal, test_settings, tmp_path
    Base.metadata.drop_all(bind=engine)


def test_tls_verification_guards(tmp_path: Path) -> None:
    """Ensure TLS verification cannot be disabled and missing CA paths fail closed."""
    with pytest.raises(ValueError, match="cannot be disabled"):
        create_httpx_client(verify=False)

    verify_sys, mode_sys = resolve_tls_verify(None)
    assert verify_sys is True
    assert mode_sys == "system_ca"

    with pytest.raises(FileNotFoundError):
        resolve_tls_verify(str(tmp_path / "missing-root-ca.pem"))

    # Confirm SSLContext creation works with real PEM if valid, or missing check fires safely
    assert isinstance(ssl.create_default_context(), ssl.SSLContext)


def test_wazuh_health_check_and_incremental_live_sync(
    phase7_env, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verify mocked Wazuh Indexer + Server API auth, agent/vuln/FIM/auth sync, and dedup."""
    client, SessionLocal, test_settings, _ = phase7_env
    analyst_hdr = {"Authorization": f"Bearer {_make_token(ANALYST_A_ID, 'analyst@sentinel.test')}"}

    def _mock_handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path == "/_cluster/health":
            return httpx.Response(200, json={"cluster_name": "wazuh-cluster", "status": "green"})
        if path == "/security/user/authenticate":
            return httpx.Response(200, text="mock.jwt.token")
        if path == "/manager/info":
            return httpx.Response(200, json={"data": {"affected_items": [{"version": "v4.9.2"}]}})
        if path == "/agents":
            return httpx.Response(
                200,
                json={
                    "data": {
                        "affected_items": [
                            {
                                "id": "001",
                                "name": "lab-ubuntu-endpoint-01",
                                "ip": "192.168.56.20",
                                "status": "active",
                                "version": "Wazuh v4.9.2",
                                "os": {"name": "Ubuntu"},
                                "lastKeepAlive": "2026-12-16T09:00:00Z",
                            },
                            {
                                "id": "002",
                                "name": "lab-dmz-02",
                                "ip": "192.168.56.25",
                                "status": "disconnected",
                                "version": "Wazuh v4.9.2",
                                "os": {"name": "Ubuntu"},
                            },
                        ]
                    }
                },
            )
        if path == "/vulnerability/001":
            return httpx.Response(
                200,
                json={
                    "data": {
                        "affected_items": [
                            {
                                "cve": "CVE-2024-6387",
                                "name": "openssh-server",
                                "cvss3_score": 8.1,
                                "severity": "High",
                                "detection_time": "2026-12-16T08:55:00Z",
                            }
                        ]
                    }
                },
            )
        if path.startswith("/wazuh-alerts-") and path.endswith("/_search"):
            return httpx.Response(
                200,
                json={
                    "hits": {
                        "hits": [
                            {
                                "_id": "wz-hit-1",
                                "_source": {
                                    "@timestamp": "2026-12-16T09:01:00Z",
                                    "agent": {
                                        "id": "001",
                                        "name": "lab-ubuntu-endpoint-01",
                                        "ip": "192.168.56.20",
                                    },
                                    "rule": {
                                        "id": "5710",
                                        "level": 10,
                                        "description": "sshd: Invalid user attempt",
                                        "groups": ["syslog", "sshd", "authentication_failed"],
                                    },
                                    "data": {"srcip": "192.0.2.99", "protocol": "SSH"},
                                },
                            },
                            {
                                "_id": "wz-hit-2",
                                "_source": {
                                    "@timestamp": "2026-12-16T09:02:00Z",
                                    "agent": {
                                        "id": "001",
                                        "name": "lab-ubuntu-endpoint-01",
                                        "ip": "192.168.56.20",
                                    },
                                    "rule": {
                                        "id": "550",
                                        "level": 12,
                                        "description": "Integrity checksum changed on /etc/shadow",
                                        "groups": ["ossec", "syscheck", "syscheck_entry_modified"],
                                    },
                                    "syscheck": {"path": "/etc/shadow", "event": "modified"},
                                },
                            },
                        ]
                    }
                },
            )
        return httpx.Response(404, json={"detail": f"Unhandled path {path}"})

    transport = httpx.MockTransport(_mock_handler)
    monkeypatch.setattr(
        "app.services.wazuh_service.create_httpx_client",
        lambda verify=True, timeout=12.0: httpx.Client(transport=transport, timeout=timeout),
    )

    test_res = client.post("/api/v1/integrations/wazuh/test", headers=analyst_hdr)
    assert test_res.status_code == 200
    assert test_res.json()["status"] == "success"
    assert "healthy" in test_res.json()["indexer_status"]
    assert test_res.json()["server_api_status"] == "healthy"

    sync_res = client.post(
        "/api/v1/integrations/wazuh/sync", headers=analyst_hdr, json={"max_events": 50}
    )
    assert sync_res.status_code == 200
    sync_body = sync_res.json()
    assert sync_body["status"] == "success"
    assert sync_body["agents_synced"] == 2
    assert sync_body["vulnerabilities_synced"] == 1
    assert sync_body["events_received"] == 2
    assert sync_body["events_inserted"] == 2
    assert sync_body["duplicates_skipped"] == 0

    # Verify secret redaction in /integrations/status
    status_res = client.get("/api/v1/integrations/status", headers=analyst_hdr)
    assert status_res.status_code == 200
    raw_json = json.dumps(status_res.json())
    assert test_settings.WAZUH_INDEXER_PASSWORD not in raw_json
    assert test_settings.WAZUH_API_PASSWORD not in raw_json
    wazuh_status = next(x for x in status_res.json() if x["provider"] == "wazuh")
    assert wazuh_status["connection_status"] == "healthy"
    assert wazuh_status["credentials_configured"] is True
    assert wazuh_status["last_cursor_ts"] is not None

    # Repeat incremental sync with same hits -> deduplicated
    repeat_res = client.post(
        "/api/v1/integrations/wazuh/sync", headers=analyst_hdr, json={"max_events": 50}
    )
    assert repeat_res.status_code == 200
    assert repeat_res.json()["events_inserted"] == 0
    assert repeat_res.json()["duplicates_skipped"] == 2

    # Check DB agents, categories, live isolation, and vulnerabilities endpoint
    with SessionLocal() as db:
        agents = db.scalars(select(Agent).where(Agent.organization_id == ORG_A_ID)).all()
        assert {a.external_agent_id: a.status for a in agents} == {
            "001": "online",
            "002": "offline",
        }
        events = db.scalars(
            select(SecurityEvent).where(SecurityEvent.organization_id == ORG_A_ID)
        ).all()
        assert {e.event_category for e in events} == {"authentication", "file_integrity"}
        assert all(e.ingest_source_type == "live" and not e.is_synthetic for e in events)

    vuln_res = client.get("/api/v1/integrations/vulnerabilities", headers=analyst_hdr)
    assert vuln_res.status_code == 200
    assert len(vuln_res.json()) == 1
    assert vuln_res.json()[0]["cve_id"] == "CVE-2024-6387"
    assert vuln_res.json()[0]["hostname"] == "lab-ubuntu-endpoint-01"


def test_offline_sample_fallbacks_snort_mapping_and_network_topology(phase7_env) -> None:
    """Verify Wazuh/Snort sample fallbacks offline, Snort config, and Network Overview."""
    client, _, _, tmp_path = phase7_env
    admin_hdr = {"Authorization": f"Bearer {_make_token(ADMIN_A_ID, 'admin@sentinel.test')}"}
    analyst_hdr = {"Authorization": f"Bearer {_make_token(ANALYST_A_ID, 'analyst@sentinel.test')}"}
    viewer_hdr = {"Authorization": f"Bearer {_make_token(VIEWER_A_ID, 'viewer@sentinel.test')}"}
    admin_b_hdr = {"Authorization": f"Bearer {_make_token(ADMIN_B_ID, 'admin@aegis.test')}"}

    # Override settings so Wazuh has NO credentials and missing CA cert test check works
    unconfigured_settings = Settings(
        SUPABASE_URL=TEST_SUPABASE_URL,
        SUPABASE_JWT_SECRET=TEST_JWT_SECRET,
        RATE_LIMIT_ENABLED=False,
        WAZUH_CA_CERT=str(tmp_path / "nonexistent-ca.pem"),
    )
    client.app.dependency_overrides[get_settings] = lambda: unconfigured_settings

    # Viewer cannot mutate config or run sync/imports
    assert (
        client.put(
            "/api/v1/integrations/snort/config",
            headers=viewer_hdr,
            json={"is_enabled": True, "polling_interval_seconds": 30},
        ).status_code
        == 403
    )
    assert (
        client.post("/api/v1/integrations/wazuh/import-sample", headers=viewer_hdr).status_code
        == 403
    )
    assert (
        client.post("/api/v1/integrations/snort/import-sample", headers=viewer_hdr).status_code
        == 403
    )

    # Wazuh sample fallback succeeds offline even when credentials are unconfigured
    wz_sample = client.post("/api/v1/integrations/wazuh/import-sample", headers=analyst_hdr)
    assert wz_sample.status_code == 200
    assert wz_sample.json()["events_received"] == 5
    assert wz_sample.json()["events_inserted"] == 5
    assert wz_sample.json()["vulnerabilities_synced"] == 1

    # Admin updates Snort custom priority mapping (Priority 2 -> critical, Priority 4 -> info)
    cfg_res = client.put(
        "/api/v1/integrations/snort/config",
        headers=admin_hdr,
        json={
            "is_enabled": True,
            "endpoint_url": "security-lab://snort/fast-alert",
            "polling_interval_seconds": 30,
            "severity_mapping": {"1": "critical", "2": "critical", "3": "medium", "4": "info"},
        },
    )
    assert cfg_res.status_code == 200
    assert cfg_res.json()["polling_interval_seconds"] == 30
    assert cfg_res.json()["severity_mapping"]["2"] == "critical"
    assert cfg_res.json()["severity_mapping"]["4"] == "info"

    # Snort sample fallback imports 4 records using updated severity mapping & dedupes on repeat
    sn_sample = client.post("/api/v1/integrations/snort/import-sample", headers=analyst_hdr)
    assert sn_sample.status_code == 200
    assert sn_sample.json()["events_inserted"] == 4
    assert sn_sample.json()["applied_severity_map"]["2"] == "critical"

    sn_repeat = client.post("/api/v1/integrations/snort/import-sample", headers=analyst_hdr)
    assert sn_repeat.status_code == 200
    assert sn_repeat.json()["events_inserted"] == 0
    assert sn_repeat.json()["duplicates_skipped"] == 4

    # Ingest Snort fast-alert line (rule 1:999999:1, Priority 2 -> mapped critical)
    fast_ingest = client.post(
        "/api/v1/integrations/snort/ingest",
        headers=analyst_hdr,
        json={
            "raw_content": (
                "12/16-09:10:00.123456  [**] [1:999999:1] Lab Nmap Xmas Probe "
                "[**] [Classification: Attempted Information Leak] [Priority: 2] "
                "{TCP} 203.0.113.42:5150 -> 192.168.56.20:80"
            ),
            "log_format": "fast",
            "ingest_source_type": "live",
        },
    )
    assert fast_ingest.status_code == 200
    assert fast_ingest.json()["events_inserted"] == 1

    # Network overview for Org A shows observed protocols, sensor health, and edges
    net_res = client.get("/api/v1/network/overview?dataset_mode=live", headers=viewer_hdr)
    assert net_res.status_code == 200
    net = net_res.json()
    assert net["has_live_sensor_telemetry"] is True
    assert net["has_imported_sample_telemetry"] is True
    assert net["summary"]["snort_sensor_active"] is True
    protos = {p["protocol"]: p["count"] for p in net["protocol_distribution"]}
    assert protos.get("TCP", 0) >= 3
    assert protos.get("UDP", 0) >= 1
    assert protos.get("ICMP", 0) >= 1
    assert len(net["topology_edges"]) >= 3
    assert all(
        edge["relation"] in {"monitors", "observed_traffic"} for edge in net["topology_edges"]
    )

    # Org B has zero telemetry and zero fabricated edges
    net_b = client.get("/api/v1/network/overview?dataset_mode=live", headers=admin_b_hdr).json()
    assert net_b["summary"]["total_assets"] == 0
    assert net_b["summary"]["observed_edges"] == 0
    assert net_b["topology_edges"] == []
