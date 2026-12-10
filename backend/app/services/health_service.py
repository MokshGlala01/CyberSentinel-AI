"""Service layer for backend health and readiness diagnostics."""

import platform
import time
from datetime import datetime, timezone

from app.core.config import Settings
from app.db.session import check_database_health
from app.schemas.health import HealthChecks, HealthResponse

_PROCESS_START_TIME = time.monotonic()


def build_health_report(settings: Settings) -> HealthResponse:
    """Assemble live runtime and dependency readiness diagnostics."""
    db_status = check_database_health()
    overall_status = "degraded" if db_status == "unreachable" else "healthy"
    supabase_configured = bool(
        settings.SUPABASE_URL and settings.effective_supabase_secret_key
    )

    return HealthResponse(
        status=overall_status,
        service=settings.APP_NAME,
        version=settings.APP_VERSION,
        phase="Phase 3 - Supabase DB, Auth & RBAC",
        environment=settings.ENVIRONMENT,
        timestamp=datetime.now(timezone.utc).isoformat(),
        uptime_seconds=round(time.monotonic() - _PROCESS_START_TIME, 2),
        python_version=platform.python_version(),
        checks=HealthChecks(
            api="ok",
            database=db_status,
        ),
        planned_modules={
            "supabase_auth": "configured" if supabase_configured else "not_configured",
            "ml_anomaly_engine": "phase_4_planned",
            "wazuh_siem": "phase_4_planned",
            "snort_ids": "phase_4_planned",
            "nmap_recon": "phase_4_planned",
            "owasp_zap": "phase_4_planned",
            "n8n_playbooks": "phase_4_planned",
        },
    )
