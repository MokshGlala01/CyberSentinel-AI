"""Service layer for backend health and readiness diagnostics."""

import platform
import time
from datetime import datetime, timezone

from app.core.config import Settings
from app.db.session import check_database_readiness
from app.schemas.health import HealthChecks, HealthResponse

_PROCESS_START_TIME = time.monotonic()


def build_health_report(settings: Settings) -> HealthResponse:
    """Assemble live runtime and dependency readiness diagnostics."""
    readiness = check_database_readiness()
    overall_status = (
        "degraded"
        if readiness.database == "unreachable" or readiness.schema_status == "incomplete"
        else "healthy"
    )
    supabase_configured = bool(
        settings.SUPABASE_URL and settings.effective_supabase_secret_key
    )

    return HealthResponse(
        status=overall_status,
        service=settings.APP_NAME,
        version=settings.APP_VERSION,
        phase="Phase 10 - AI Assistant, n8n Automation & Report Generation",
        environment=settings.ENVIRONMENT,
        timestamp=datetime.now(timezone.utc).isoformat(),
        uptime_seconds=round(time.monotonic() - _PROCESS_START_TIME, 2),
        python_version=platform.python_version(),
        checks=HealthChecks(
            api="ok",
            database=readiness.database,
            database_detail=readiness.detail,
            schema_status=readiness.schema_status,
        ),
        planned_modules={
            "supabase_auth": "configured" if supabase_configured else "not_configured",
            "siem_ingestion": "active",
            "correlation_engine": "active",
            "incident_response": "active",
            "defensive_playbooks": "simulated_default",
            "digital_forensics": "active",
            "evidence_vault": "active",
            "forensic_pdf_reports": "active",
            "wazuh_siem": "active",
            "snort_ids": "active",
            "ml_anomaly_engine": "active",
            "threat_intelligence": "active",
            "nmap_recon": "report_import_and_lab_approved",
            "owasp_zap": "report_import_and_lab_approved",
            "n8n_playbooks": "active",
            "ai_assistant": "active",
            "report_center": "active",
        },
    )
