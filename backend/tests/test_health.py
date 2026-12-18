"""Unit and API tests for the health-check endpoint."""

from fastapi.testclient import TestClient

from app.core.config import Settings, get_settings
from app.main import create_app


def _stateless_settings() -> Settings:
    return Settings(
        DATABASE_URL=None,
        SUPABASE_URL=None,
        SUPABASE_SECRET_KEY=None,
    )


def test_root_metadata() -> None:
    """Verify root endpoint returns service metadata and health path."""
    app = create_app(_stateless_settings())
    client = TestClient(app)
    response = client.get("/")

    assert response.status_code == 200
    payload = response.json()
    assert payload["service"] == "CyberSentinel AI API"
    assert payload["health"] == "/api/v1/health"


def test_health_check_endpoint() -> None:
    """Verify GET /api/v1/health returns valid diagnostics."""
    app = create_app(_stateless_settings())
    app.dependency_overrides[get_settings] = _stateless_settings
    client = TestClient(app)
    response = client.get("/api/v1/health")

    assert response.status_code == 200
    payload = response.json()

    assert payload["status"] in {"healthy", "degraded"}
    assert payload["service"] == "CyberSentinel AI API"
    assert payload["version"] == "0.1.0"
    assert payload["phase"] == "Phase 9 - Cyber Threat Intelligence & Vulnerability Assessment"
    assert payload["checks"]["api"] == "ok"
    assert payload["checks"]["database"] in {
        "not_configured",
        "connected",
        "unreachable",
    }
    assert isinstance(payload["uptime_seconds"], float)
    assert "supabase_auth" in payload["planned_modules"]


def test_health_cors_headers() -> None:
    """Verify CORS headers allow requests from the local Next.js frontend."""
    app = create_app(_stateless_settings())
    app.dependency_overrides[get_settings] = _stateless_settings
    client = TestClient(app)
    response = client.get(
        "/api/v1/health",
        headers={"Origin": "http://localhost:3000"},
    )

    assert response.status_code == 200
    assert response.headers.get("access-control-allow-origin") == "http://localhost:3000"
