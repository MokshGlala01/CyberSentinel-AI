"""Phase 4 automated tests for SIEM adapters, ingestion, isolation, dashboard, and rate limiting."""

import ipaddress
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
from app.models.soc import Alert, Asset, Incident, Notification

TEST_JWT_SECRET = "unit-test-supabase-jwt-secret-32-chars-min"
TEST_SUPABASE_URL = "https://unit-test.supabase.co"

ORG_A_ID = UUID("11111111-1111-4111-8111-111111111111")
ORG_B_ID = UUID("22222222-2222-4222-8222-222222222222")

ADMIN_A_ID = UUID("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa1")
ANALYST_A_ID = UUID("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa2")
VIEWER_A_ID = UUID("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa3")
ADMIN_B_ID = UUID("bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbb1")

RFC5737_NETS = [
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
]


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
def siem_env() -> Generator[tuple[TestClient, dict[str, UUID]], None, None]:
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
                Organization(id=ORG_A_ID, name="Sentinel Labs", slug="sentinel-labs"),
                Organization(id=ORG_B_ID, name="Aegis Corp", slug="aegis-corp"),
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
        asset_a = Asset(
            id=uuid4(),
            organization_id=ORG_A_ID,
            hostname="prod-auth-01",
            ip_address="192.0.2.15",
            os_family="Ubuntu 24.04",
        )
        alert_a = Alert(
            id=uuid4(),
            organization_id=ORG_A_ID,
            source="wazuh",
            title="Critical Alert A",
            severity="critical",
            status="new",
        )
        incident_a = Incident(
            id=uuid4(),
            organization_id=ORG_A_ID,
            case_number="INC-A-100",
            title="Active Investigation",
            severity="critical",
            status="investigating",
        )
        notif_a = Notification(
            id=uuid4(),
            organization_id=ORG_A_ID,
            recipient_id=ANALYST_A_ID,
            title="SIEM Rule Triggered",
            message="Test notification",
            severity="high",
        )
        db.add_all([asset_a, alert_a, incident_a, notif_a])
        db.commit()
        ids = {"asset_a_id": asset_a.id, "notif_a_id": notif_a.id}

    test_settings = Settings(
        SUPABASE_URL=TEST_SUPABASE_URL,
        SUPABASE_JWT_SECRET=TEST_JWT_SECRET,
        RATE_LIMIT_ENABLED=True,
        RATE_LIMIT_REQUESTS=120,
        RATE_LIMIT_WINDOW_SECONDS=60,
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

    yield TestClient(app), ids
    Base.metadata.drop_all(bind=engine)


def test_multi_format_ingestion_normalization_and_deduplication(siem_env) -> None:
    client, _ = siem_env
    analyst_hdr = {"Authorization": f"Bearer {_make_token(ANALYST_A_ID, 'analyst@sentinel.test')}"}

    # 1. Wazuh JSON
    wazuh_payload = json.dumps(
        {
            "id": "w-1",
            "timestamp": "2026-12-10T18:00:00Z",
            "rule": {
                "id": "5712",
                "level": 12,
                "description": "SSHD brute force",
                "groups": ["authentication_failed"],
                "mitre": {"id": ["T1110"], "tactic": ["Credential Access"]},
            },
            "agent": {"name": "prod-auth-01", "ip": "192.0.2.15"},
            "data": {"srcip": "198.51.100.44", "protocol": "SSH"},
        }
    )
    res_w = client.post(
        "/api/v1/events/ingest",
        headers=analyst_hdr,
        json={"format": "wazuh", "content": wazuh_payload, "ingest_source_type": "imported"},
    )
    assert res_w.status_code == 201
    assert res_w.json()["inserted_count"] == 1

    # Duplicate ingestion must be deduplicated
    res_w_dup = client.post(
        "/api/v1/events/ingest",
        headers=analyst_hdr,
        json={"format": "wazuh", "content": wazuh_payload, "ingest_source_type": "imported"},
    )
    assert res_w_dup.status_code == 201
    assert res_w_dup.json()["inserted_count"] == 0
    assert res_w_dup.json()["duplicate_count"] == 1

    # 2. Snort fast alert
    snort_line = (
        "12/10-18:05:00.123456 [**] [1:2019401:5] ET EXPLOIT SQLi Attempt [**] "
        "[Classification: Web Application Attack] [Priority: 1] {TCP} "
        "203.0.113.71:51244 -> 192.0.2.15:443"
    )
    res_s = client.post(
        "/api/v1/events/ingest",
        headers=analyst_hdr,
        json={"format": "snort", "content": snort_line, "ingest_source_type": "imported"},
    )
    assert res_s.status_code == 201
    assert res_s.json()["inserted_count"] == 1

    # 3. Windows Event XML
    win_xml = """<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
      <System>
        <EventID>4625</EventID>
        <Level>2</Level>
        <TimeCreated SystemTime="2026-12-10T18:10:00Z"/>
        <EventRecordID>9001</EventRecordID>
        <Channel>Security</Channel>
        <Computer>fin-ws-019</Computer>
      </System>
      <EventData>
        <Data Name="TargetUserName">Administrator</Data>
        <Data Name="IpAddress">198.51.100.88</Data>
      </EventData>
    </Event>"""
    res_win = client.post(
        "/api/v1/events/ingest",
        headers=analyst_hdr,
        json={"format": "windows_event", "content": win_xml, "ingest_source_type": "imported"},
    )
    assert res_win.status_code == 201
    assert res_win.json()["inserted_count"] == 1

    # 4. Linux auth log
    linux_line = (
        "2026-12-10T18:12:00Z prod-auth-01 sshd[4412]: "
        "Failed password for invalid user admin from 203.0.113.19 port 22441 ssh2"
    )
    res_lnx = client.post(
        "/api/v1/events/ingest",
        headers=analyst_hdr,
        json={"format": "linux_auth", "content": linux_line, "ingest_source_type": "imported"},
    )
    assert res_lnx.status_code == 201
    assert res_lnx.json()["inserted_count"] == 1

    # 5. CSV file upload + invalid extension check
    csv_bytes = (
        b"timestamp,source,hostname,source_ip,destination_ip,protocol,event_category,severity,rule_id,description\n"
        b"2026-12-10T18:15:00Z,json_import,edge-fw-02,192.0.2.99,198.51.100.10,TCP,firewall_drop,medium,FW-10,=CMD('calc')\n"
    )
    res_csv = client.post(
        "/api/v1/events/import",
        headers=analyst_hdr,
        files={"file": ("sample.csv", csv_bytes, "text/csv")},
        data={"format": "csv"},
    )
    assert res_csv.status_code == 201
    assert res_csv.json()["inserted_count"] == 1

    res_bad_ext = client.post(
        "/api/v1/events/import",
        headers=analyst_hdr,
        files={"file": ("payload.exe", b"MZ", "application/octet-stream")},
    )
    assert res_bad_ext.status_code == 400

    # Verify normalized schema fields, search, filters, detail API & CSV formula neutralization
    res_list = client.get(
        "/api/v1/events?dataset_mode=imported&severity=critical&q=SQLi",
        headers=analyst_hdr,
    )
    assert res_list.status_code == 200
    body = res_list.json()
    assert body["is_realtime_monitoring"] is False
    assert body["total"] == 1
    evt = body["items"][0]
    for field in (
        "id",
        "timestamp",
        "organization_id",
        "source",
        "hostname",
        "source_ip",
        "destination_ip",
        "protocol",
        "event_category",
        "severity",
        "rule_id",
        "description",
        "raw_event_ref",
    ):
        assert field in evt

    # Event details API
    res_detail = client.get(f"/api/v1/events/{evt['id']}", headers=analyst_hdr)
    assert res_detail.status_code == 200
    assert "raw_payload" in res_detail.json()

    # CSV export neutralizes leading '=' formula injection
    res_export = client.get(
        "/api/v1/events/export?dataset_mode=imported",
        headers=analyst_hdr,
    )
    assert res_export.status_code == 200
    assert "'=CMD('calc')" in res_export.text


def test_synthetic_dataset_isolation_and_reserved_ips(siem_env) -> None:
    client, _ = siem_env
    analyst_hdr = {"Authorization": f"Bearer {_make_token(ANALYST_A_ID, 'analyst@sentinel.test')}"}
    admin_b_hdr = {"Authorization": f"Bearer {_make_token(ADMIN_B_ID, 'admin@aegis.test')}"}

    # Seed 220 synthetic events in Org A
    res_seed = client.post(
        "/api/v1/events/synthetic-seed",
        headers=analyst_hdr,
        json={"count": 220},
    )
    assert res_seed.status_code == 201
    seed_data = res_seed.json()
    assert seed_data["generated_count"] == 220
    assert seed_data["inserted_count"] == 220
    assert seed_data["is_realtime_monitoring"] is False

    # Synthetic events must appear under dataset_mode=synthetic with RFC 5737 IPs only
    res_syn = client.get(
        "/api/v1/events?dataset_mode=synthetic&page=1&page_size=50",
        headers=analyst_hdr,
    )
    assert res_syn.status_code == 200
    syn_body = res_syn.json()
    assert syn_body["total"] == 220
    assert syn_body["is_realtime_monitoring"] is False
    for item in syn_body["items"]:
        assert item["is_synthetic"] is True
        src = ipaddress.ip_address(item["source_ip"])
        dst = ipaddress.ip_address(item["destination_ip"])
        assert any(src in net for net in RFC5737_NETS)
        assert any(dst in net for net in RFC5737_NETS)

    # Synthetic events MUST NOT mix into live monitoring or imported views
    res_live = client.get("/api/v1/events?dataset_mode=live", headers=analyst_hdr)
    assert res_live.status_code == 200
    assert res_live.json()["total"] == 0
    assert res_live.json()["is_realtime_monitoring"] is True

    # Org B MUST NOT see Org A synthetic events
    res_org_b = client.get("/api/v1/events?dataset_mode=synthetic", headers=admin_b_hdr)
    assert res_org_b.status_code == 200
    assert res_org_b.json()["total"] == 0

    # Dashboard metrics strictly respect dataset_mode and honesty flag
    dash_syn = client.get("/api/v1/dashboard?dataset_mode=synthetic", headers=analyst_hdr)
    assert dash_syn.status_code == 200
    dash_syn_json = dash_syn.json()
    assert dash_syn_json["total_events"] == 220
    assert dash_syn_json["is_realtime_monitoring"] is False
    # Live assets are strictly excluded from synthetic dataset metrics
    assert dash_syn_json["monitored_endpoints"] == 0

    dash_live = client.get("/api/v1/dashboard?dataset_mode=live", headers=analyst_hdr)
    assert dash_live.status_code == 200
    assert dash_live.json()["total_events"] == 0
    assert dash_live.json()["is_realtime_monitoring"] is True
    assert dash_live.json()["monitored_endpoints"] == 1


def test_agents_notifications_swagger_and_rate_limit(siem_env) -> None:
    client, ids = siem_env
    admin_hdr = {"Authorization": f"Bearer {_make_token(ADMIN_A_ID, 'admin@sentinel.test')}"}
    analyst_hdr = {"Authorization": f"Bearer {_make_token(ANALYST_A_ID, 'analyst@sentinel.test')}"}

    # Register & list agents (Admin only write, all org members read)
    res_forbidden = client.post(
        "/api/v1/agents",
        headers=analyst_hdr,
        json={"agent_name": "wazuh-01", "agent_type": "wazuh", "external_agent_id": "AG-99"},
    )
    assert res_forbidden.status_code == 403

    res_agent = client.post(
        "/api/v1/agents",
        headers=admin_hdr,
        json={
            "agent_name": "wazuh-prod-auth-01",
            "agent_type": "wazuh",
            "external_agent_id": "AG-001",
            "asset_id": str(ids["asset_a_id"]),
        },
    )
    assert res_agent.status_code == 201
    assert len(client.get("/api/v1/agents", headers=analyst_hdr).json()) == 1

    # Notifications list & mark read
    res_notifs = client.get("/api/v1/notifications", headers=analyst_hdr)
    assert res_notifs.status_code == 200
    assert len(res_notifs.json()) == 1
    res_read = client.patch(
        f"/api/v1/notifications/{ids['notif_a_id']}/read",
        headers=analyst_hdr,
    )
    assert res_read.status_code == 200
    assert res_read.json()["is_read"] is True

    # Swagger / OpenAPI schema available
    assert client.get("/docs").status_code == 200
    openapi = client.get("/openapi.json")
    assert openapi.status_code == 200
    paths = openapi.json()["paths"]
    for expected in (
        "/api/v1/health",
        "/api/v1/dashboard",
        "/api/v1/events",
        "/api/v1/alerts",
        "/api/v1/assets",
        "/api/v1/agents",
        "/api/v1/notifications",
        "/api/v1/integrations",
    ):
        assert expected in paths

    # Rate limit enforcement test with dedicated low-limit app instance
    low_limit_settings = Settings(
        SUPABASE_URL=TEST_SUPABASE_URL,
        SUPABASE_JWT_SECRET=TEST_JWT_SECRET,
        RATE_LIMIT_ENABLED=True,
        RATE_LIMIT_REQUESTS=2,
        RATE_LIMIT_WINDOW_SECONDS=60,
    )
    limited_client = TestClient(create_app(low_limit_settings))
    assert limited_client.get("/api/v1/alerts").status_code == 401
    assert limited_client.get("/api/v1/alerts").status_code == 401
    assert limited_client.get("/api/v1/alerts").status_code == 429
