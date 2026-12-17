"""Phase 8 backend tests: ML models, genuine metrics, schema guards, and DB persistence."""

from __future__ import annotations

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
from app.models.soc import MLPrediction, SecurityEvent

TEST_JWT_SECRET = "unit-test-supabase-jwt-secret-32-chars-min"
TEST_SUPABASE_URL = "https://unit-test.supabase.co"

ORG_A_ID = UUID("11111111-1111-4111-8111-111111111111")
ORG_B_ID = UUID("22222222-2222-4222-8222-222222222222")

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


def _sample_flow(attack: bool = False) -> dict[str, object]:
    return {
        "proto": "tcp",
        "service": "http" if not attack else "-",
        "state": "FIN" if not attack else "INT",
        "dur": 0.14 if not attack else 0.0004,
        "spkts": 14 if not attack else 2,
        "dpkts": 12 if not attack else 0,
        "sbytes": 1820 if not attack else 114,
        "dbytes": 9420 if not attack else 0,
        "rate": 165.0 if not attack else 98000.0,
        "sload": 94000.0 if not attack else 920000.0,
        "dload": 540000.0 if not attack else 0.0,
        "sloss": 2 if not attack else 0,
        "dloss": 4 if not attack else 0,
        "sinpkt": 10.2 if not attack else 0.01,
        "dinpkt": 11.4 if not attack else 0.0,
        "sjit": 12.0 if not attack else 0.0,
        "djit": 15.0 if not attack else 0.0,
        "swin": 255 if not attack else 0,
        "stcpb": 1418618200 if not attack else 0,
        "dtcpb": 3829104100 if not attack else 0,
        "dwin": 255 if not attack else 0,
        "tcprtt": 0.004 if not attack else 0.0,
        "synack": 0.002 if not attack else 0.0,
        "ackdat": 0.002 if not attack else 0.0,
        "smean": 130 if not attack else 57,
        "dmean": 785 if not attack else 0,
        "trans_depth": 1 if not attack else 0,
        "response_body_len": 4100 if not attack else 0,
        "ct_src_dport_ltm": 1 if not attack else 20,
        "ct_dst_sport_ltm": 1 if not attack else 14,
        "is_ftp_login": 0,
        "ct_ftp_cmd": 0,
        "ct_flw_http_mthd": 1 if not attack else 0,
        "is_sm_ips_ports": 0,
    }


@pytest.fixture()
def phase8_env() -> Generator[
    tuple[TestClient, sessionmaker[Session], dict[str, UUID]], None, None
]:
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
        future=True,
    )
    Base.metadata.create_all(bind=engine)
    TestingSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)

    wazuh_event_id = uuid4()
    with TestingSessionLocal() as db:
        db.add_all(
            [
                Organization(id=ORG_A_ID, name="Sentinel Defense Labs", slug="sentinel-labs"),
                Organization(id=ORG_B_ID, name="Aegis Cloud Corp", slug="aegis-corp"),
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
                SecurityEvent(
                    id=wazuh_event_id,
                    organization_id=ORG_A_ID,
                    source="wazuh",
                    event_type="Integrity checksum changed on /etc/passwd",
                    severity="high",
                    hostname="lab-ubuntu-endpoint-01",
                    event_category="file_integrity",
                    rule_id="550",
                    raw_event_ref="wazuh-fim-550",
                    ingest_source_type="imported",
                    is_synthetic=False,
                    raw_payload={"syscheck": {"path": "/etc/passwd", "event": "modified"}},
                ),
            ]
        )
        db.commit()

    test_settings = Settings(
        SUPABASE_URL=TEST_SUPABASE_URL,
        SUPABASE_JWT_SECRET=TEST_JWT_SECRET,
        RATE_LIMIT_ENABLED=False,
        ML_MODELS_DIR="../ml/models",
        ML_EVALUATION_PATH="../ml/evaluation/model_evaluation_report.json",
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

    yield TestClient(app), TestingSessionLocal, {"wazuh_event_id": wazuh_event_id}
    Base.metadata.drop_all(bind=engine)


def test_ml_models_metrics_inference_csv_and_incompatible_event_guard(phase8_env) -> None:
    client, SessionLocal, ids = phase8_env
    analyst_hdr = {"Authorization": f"Bearer {_make_token(ANALYST_A_ID, 'analyst@sentinel.test')}"}
    viewer_hdr = {"Authorization": f"Bearer {_make_token(VIEWER_A_ID, 'viewer@sentinel.test')}"}
    admin_b_hdr = {"Authorization": f"Bearer {_make_token(ADMIN_B_ID, 'admin@aegis.test')}"}

    models_res = client.get("/api/v1/ml/models", headers=viewer_hdr)
    assert models_res.status_code == 200
    models = models_res.json()
    assert len(models) == 2
    assert all(m["artifact_available"] for m in models)

    metrics_res = client.get("/api/v1/ml/metrics", headers=viewer_hdr)
    assert metrics_res.status_code == 200
    metrics = metrics_res.json()
    assert metrics["artifacts_ready"] is True
    assert metrics["models"]["random_forest"]["metrics"]["roc_auc"] > 0.8

    # Viewer cannot run inference mutations
    assert (
        client.post(
            "/api/v1/ml/predict",
            headers=viewer_hdr,
            json={"records": [_sample_flow(False)]},
        ).status_code
        == 403
    )

    # Schema validation rejects missing or extra fields strictly
    bad_payload = _sample_flow(False)
    del bad_payload["dur"]
    assert (
        client.post(
            "/api/v1/ml/predict",
            headers=analyst_hdr,
            json={"records": [bad_payload]},
        ).status_code
        == 422
    )

    # Supervised Random Forest batch prediction + DB persistence
    rf_res = client.post(
        "/api/v1/ml/predict",
        headers=analyst_hdr,
        json={
            "records": [_sample_flow(False), _sample_flow(True)],
            "input_references": ["flow-normal-01", "flow-attack-02"],
        },
    )
    assert rf_res.status_code == 200
    rf_body = rf_res.json()
    assert rf_body["model_version"] == "1.0.0"
    assert rf_body["total_records"] == 2
    assert all(p["evaluation_status"] == "evaluated" for p in rf_body["predictions"])

    # Unsupervised Isolation Forest anomaly scoring + DB persistence
    if_res = client.post(
        "/api/v1/ml/anomaly",
        headers=analyst_hdr,
        json={"records": [_sample_flow(False), _sample_flow(True)]},
    )
    assert if_res.status_code == 200
    assert if_res.json()["prediction_type"] == "anomaly"
    assert all(0.0 <= p["anomaly_score"] <= 1.0 for p in if_res.json()["predictions"])

    # CSV upload guard: incompatible CSV rejected cleanly (422), compatible CSV accepted (200)
    bad_csv = "source,hostname,severity\nwazuh,test-ubuntu,high\n"
    assert (
        client.post(
            "/api/v1/ml/predict-csv",
            headers=analyst_hdr,
            files={"file": ("wazuh.csv", bad_csv.encode("utf-8"), "text/csv")},
        ).status_code
        == 422
    )

    flow_row = _sample_flow(True)
    cols = list(flow_row.keys())
    csv_body = ",".join(cols) + "\n" + ",".join(str(flow_row[c]) for c in cols) + "\n"
    csv_res = client.post(
        "/api/v1/ml/predict-csv?mode=classification",
        headers=analyst_hdr,
        files={"file": ("flows.csv", csv_body.encode("utf-8"), "text/csv")},
    )
    assert csv_res.status_code == 200
    assert csv_res.json()["total_records"] == 1

    # Incompatible Wazuh FIM SIEM event is NEVER fed to flow model -> recorded as not_evaluated
    siem_eval = client.post(
        f"/api/v1/ml/evaluate-siem-event/{ids['wazuh_event_id']}",
        headers=analyst_hdr,
    )
    assert siem_eval.status_code == 200
    ev_body = siem_eval.json()
    assert ev_body["evaluation_status"] == "not_evaluated"
    assert ev_body["prediction_type"] == "unsupported"
    assert ev_body["rule_based_severity"] == "high"
    assert "UNSW-NB15" in ev_body["not_evaluated_reason"]

    # Stored predictions visible to Org A, isolated from Org B
    preds_a = client.get("/api/v1/ml/predictions", headers=viewer_hdr).json()
    assert len(preds_a) == 6
    assert any(p["evaluation_status"] == "not_evaluated" for p in preds_a)
    assert client.get("/api/v1/ml/predictions", headers=admin_b_hdr).json() == []

    with SessionLocal() as db:
        rows = db.scalars(
            select(MLPrediction).where(MLPrediction.organization_id == ORG_A_ID)
        ).all()
        assert len(rows) == 6


def test_missing_artifacts_never_fabricates_metrics(phase8_env, tmp_path: Path) -> None:
    client, _, _ = phase8_env
    viewer_hdr = {"Authorization": f"Bearer {_make_token(VIEWER_A_ID, 'viewer@sentinel.test')}"}

    empty_settings = Settings(
        SUPABASE_URL=TEST_SUPABASE_URL,
        SUPABASE_JWT_SECRET=TEST_JWT_SECRET,
        RATE_LIMIT_ENABLED=False,
        ML_MODELS_DIR=str(tmp_path / "empty_models"),
        ML_EVALUATION_PATH=str(tmp_path / "missing_eval.json"),
    )
    client.app.dependency_overrides[get_settings] = lambda: empty_settings

    metrics = client.get("/api/v1/ml/metrics", headers=viewer_hdr).json()
    assert metrics["artifacts_ready"] is False
    assert metrics["models"] == {}

    models = client.get("/api/v1/ml/models", headers=viewer_hdr).json()
    assert all(m["artifact_available"] is False for m in models)
    assert json.dumps(models).find("accuracy") == -1
