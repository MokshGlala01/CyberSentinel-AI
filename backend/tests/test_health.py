"""Unit and API tests for the Phase 1 health-check endpoint."""

from fastapi.testclient import TestClient

from app.main import create_app


def test_root_metadata() -> None:
    """Verify root endpoint returns service metadata and health path."""
    client = TestClient(create_app())
    response = client.get("/")

    assert response.status_code == 200
    payload = response.json()
    assert payload["service"] == "CyberSentinel AI API"
    assert payload["health"] == "/api/v1/health"


def test_health_check_endpoint() -> None:
    """Verify GET /api/v1/health returns healthy Phase 1 diagnostics."""
    client = TestClient(create_app())
    response = client.get("/api/v1/health")

    assert response.status_code == 200
    payload = response.json()

    assert payload["status"] == "healthy"
    assert payload["service"] == "CyberSentinel AI API"
    assert payload["version"] == "0.1.0"
    assert payload["phase"] == "Phase 1 - Foundation & Connectivity"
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
    client = TestClient(create_app())
    response = client.get(
        "/api/v1/health",
        headers={"Origin": "http://localhost:3000"},
    )

    assert response.status_code == 200
    assert response.headers.get("access-control-allow-origin") == "http://localhost:3000"
