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
    assert payload["phase"] == "Phase 10 - AI Assistant, n8n Automation & Report Generation"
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


def test_cors_preflight_allows_no_store_headers() -> None:
    """Verify CORS preflight allows Cache-Control and Pragma sent by cache: no-store fetches."""
    app = create_app(_stateless_settings())
    app.dependency_overrides[get_settings] = _stateless_settings
    client = TestClient(app)
    response = client.options(
        "/api/v1/auth/me",
        headers={
            "Origin": "http://localhost:3000",
            "Access-Control-Request-Method": "GET",
            "Access-Control-Request-Headers": (
                "authorization,cache-control,content-type,pragma,x-organization-id"
            ),
        },
    )

    assert response.status_code == 200
    assert response.headers.get("access-control-allow-origin") == "http://localhost:3000"


def test_cors_origins_strips_trailing_slash_and_permits_vercel_origin() -> None:
    """Verify trailing slashes in CORS_ORIGINS are stripped without weakening allowlist."""
    prod_settings = Settings(
        DATABASE_URL=None,
        SUPABASE_URL=None,
        SUPABASE_SECRET_KEY=None,
        CORS_ORIGINS="https://cyber-sentinel-ai-phi.vercel.app/, http://localhost:3000/",
    )
    assert prod_settings.CORS_ORIGINS == [
        "https://cyber-sentinel-ai-phi.vercel.app",
        "http://localhost:3000",
    ]
    app = create_app(prod_settings)
    client = TestClient(app)

    allowed = client.options(
        "/api/v1/incidents",
        headers={
            "Origin": "https://cyber-sentinel-ai-phi.vercel.app",
            "Access-Control-Request-Method": "POST",
            "Access-Control-Request-Headers": (
                "authorization,cache-control,content-type,pragma,x-organization-id"
            ),
        },
    )
    assert allowed.status_code == 200
    assert (
        allowed.headers.get("access-control-allow-origin")
        == "https://cyber-sentinel-ai-phi.vercel.app"
    )

    blocked = client.options(
        "/api/v1/incidents",
        headers={
            "Origin": "https://evil.example.com",
            "Access-Control-Request-Method": "POST",
        },
    )
    assert blocked.status_code == 400
    assert "access-control-allow-origin" not in blocked.headers
