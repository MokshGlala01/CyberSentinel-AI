"""Wazuh SIEM, Snort IDS, Vulnerability Findings, and Network Monitoring API routes."""

from __future__ import annotations

from typing import Literal
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.adapters.snort_adapter import DEFAULT_SNORT_PRIORITY_MAP
from app.api.deps import OrgContext, get_org_context, require_roles
from app.core.config import Settings, get_settings
from app.db.session import require_db
from app.models.soc import Asset, IntegrationSetting, IntegrationSyncLog, VulnerabilityFinding
from app.schemas.integrations import (
    IntegrationConnectorConfigUpdate,
    IntegrationConnectorStatus,
    IntegrationSyncLogOut,
    NetworkOverviewResponse,
    SnortIngestRequest,
    SnortSyncResponse,
    VulnerabilityFindingOut,
    WazuhSyncRequest,
    WazuhSyncResponse,
)
from app.services.audit_service import record_audit_event
from app.services.network_service import build_network_overview
from app.services.snort_service import SnortConnectorService
from app.services.wazuh_service import (
    WazuhConnectorService,
    _is_real_value,
    get_or_create_integration_setting,
)

router = APIRouter(tags=["Sensor Integrations & Network"])

CONNECTOR_METADATA = {
    "wazuh": "Wazuh SIEM (Indexer + Server API)",
    "snort": "Snort Network IDS",
    "nmap": "Nmap Network Discovery",
    "owasp_zap": "OWASP ZAP Web Scanner",
    "n8n": "n8n SOAR Automation",
    "slack": "Slack Alerting",
}


def _build_connector_status(
    db: Session,
    *,
    organization_id: UUID,
    provider: str,
    setting: IntegrationSetting | None,
    settings: Settings,
) -> IntegrationConnectorStatus:
    cfg = dict(setting.config or {}) if setting else {}
    logs = db.scalars(
        select(IntegrationSyncLog)
        .where(
            IntegrationSyncLog.organization_id == organization_id,
            IntegrationSyncLog.provider == provider,
        )
        .order_by(IntegrationSyncLog.created_at.desc())
        .limit(8)
    ).all()

    last_status_raw = cfg.get("last_status")
    last_error = cfg.get("last_error")

    if provider == "wazuh":
        indexer_ok = WazuhConnectorService.is_indexer_configured(settings)
        api_ok = WazuhConnectorService.is_server_api_configured(settings)
        creds_ok = indexer_ok or api_ok
        ca_configured = _is_real_value(settings.WAZUH_CA_CERT)
        tls_mode: Literal["custom_ca", "system_ca", "not_applicable"] = (
            "custom_ca" if ca_configured else "system_ca"
        )
        endpoint_url = (
            setting.endpoint_url if setting and setting.endpoint_url else None
        ) or settings.WAZUH_INDEXER_URL
        secondary_url = settings.WAZUH_API_URL
        if last_status_raw in {"healthy", "error", "not_configured"}:
            conn_status = last_status_raw
        elif creds_ok:
            conn_status = "configured"
        else:
            conn_status = "not_configured"
        severity_map: dict[str, str] = {}
    elif provider == "snort":
        creds_ok = True
        ca_configured = False
        tls_mode = "not_applicable"
        endpoint_url = setting.endpoint_url if setting else "security-lab://snort/alert"
        secondary_url = None
        if last_status_raw in {"healthy", "error", "configured"}:
            conn_status = last_status_raw
        else:
            conn_status = "configured" if (setting and setting.is_enabled) else "not_configured"
        raw_map = cfg.get("severity_mapping")
        severity_map = {
            **DEFAULT_SNORT_PRIORITY_MAP,
            **(raw_map if isinstance(raw_map, dict) else {}),
        }
    else:
        creds_ok = bool(setting and setting.endpoint_url)
        ca_configured = False
        tls_mode = "not_applicable"
        endpoint_url = setting.endpoint_url if setting else None
        secondary_url = None
        conn_status = "configured" if (setting and setting.is_enabled) else "not_configured"
        severity_map = {}

    sanitized_cfg = {
        k: v
        for k, v in cfg.items()
        if "password" not in k.lower() and "secret" not in k.lower() and "token" not in k.lower()
    }

    return IntegrationConnectorStatus(
        provider=provider,
        display_name=CONNECTOR_METADATA.get(provider, provider.title()),
        is_enabled=setting.is_enabled if setting else False,
        endpoint_url=endpoint_url,
        secondary_url=secondary_url,
        connection_status=conn_status,
        tls_mode=tls_mode,
        tls_ca_configured=ca_configured,
        credentials_configured=creds_ok,
        polling_interval_seconds=int(cfg.get("polling_interval_seconds", 60)),
        last_sync_at=cfg.get("last_sync_at"),
        last_cursor_ts=cfg.get("last_cursor_ts"),
        last_sync_mode=cfg.get("last_sync_mode"),
        last_error=last_error,
        stats=dict(cfg.get("stats") or {}),
        severity_mapping=severity_map,
        config=sanitized_cfg,
        recent_logs=[IntegrationSyncLogOut.model_validate(log) for log in logs],
    )


@router.get("/integrations/status", response_model=list[IntegrationConnectorStatus])
def get_integrations_status(
    ctx: OrgContext = Depends(get_org_context),
    db: Session = Depends(require_db),
    settings: Settings = Depends(get_settings),
) -> list[IntegrationConnectorStatus]:
    """Return health, sync stats, TLS status, and recent sync history for sensor connectors."""
    rows = db.scalars(
        select(IntegrationSetting).where(IntegrationSetting.organization_id == ctx.organization.id)
    ).all()
    by_provider = {row.provider: row for row in rows}
    ordered_providers = ["wazuh", "snort"] + [
        p for p in sorted(by_provider.keys()) if p not in {"wazuh", "snort"}
    ]
    return [
        _build_connector_status(
            db,
            organization_id=ctx.organization.id,
            provider=provider,
            setting=by_provider.get(provider),
            settings=settings,
        )
        for provider in ordered_providers
    ]


@router.put("/integrations/{provider}/config", response_model=IntegrationConnectorStatus)
def update_connector_config(
    provider: str,
    request: Request,
    payload: IntegrationConnectorConfigUpdate,
    ctx: OrgContext = Depends(require_roles("administrator")),
    db: Session = Depends(require_db),
    settings: Settings = Depends(get_settings),
) -> IntegrationConnectorStatus:
    """Update polling interval, endpoint URL, enabled flag, or Snort priority map (Admin only)."""
    if provider not in CONNECTOR_METADATA:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Unsupported integration provider.",
        )

    setting = get_or_create_integration_setting(db, ctx.organization.id, provider)
    cfg = dict(setting.config or {})
    cfg["polling_interval_seconds"] = payload.polling_interval_seconds
    if payload.severity_mapping is not None:
        cfg["severity_mapping"] = dict(payload.severity_mapping)
    for k, v in payload.extra_config.items():
        if "password" in k.lower() or "secret" in k.lower():
            continue
        cfg[k] = v

    setting.is_enabled = payload.is_enabled
    if payload.endpoint_url is not None:
        setting.endpoint_url = payload.endpoint_url.strip() or None
    setting.config = cfg
    setting.updated_by = ctx.user_id

    db.add(setting)
    db.commit()
    db.refresh(setting)

    record_audit_event(
        db,
        organization_id=ctx.organization.id,
        actor_id=ctx.user_id,
        action="INTEGRATION_CONFIG_UPDATED",
        resource_type="integration_setting",
        resource_id=setting.id,
        ip_address=request.client.host if request.client else None,
        metadata={
            "provider": provider,
            "is_enabled": setting.is_enabled,
            "polling_interval_seconds": payload.polling_interval_seconds,
        },
    )

    return _build_connector_status(
        db,
        organization_id=ctx.organization.id,
        provider=provider,
        setting=setting,
        settings=settings,
    )


@router.post("/integrations/wazuh/test", response_model=WazuhSyncResponse)
def test_wazuh_connection(
    request: Request,
    ctx: OrgContext = Depends(require_roles("administrator", "soc_analyst")),
    db: Session = Depends(require_db),
    settings: Settings = Depends(get_settings),
) -> WazuhSyncResponse:
    """Test Wazuh Indexer & Server API connectivity and TLS certificate validation."""
    return WazuhConnectorService().test_connection(
        db,
        organization_id=ctx.organization.id,
        actor_id=ctx.user_id,
        settings=settings,
        ip_address=request.client.host if request.client else None,
    )


@router.post("/integrations/wazuh/sync", response_model=WazuhSyncResponse)
def sync_wazuh_live(
    request: Request,
    payload: WazuhSyncRequest = WazuhSyncRequest(),
    ctx: OrgContext = Depends(require_roles("administrator", "soc_analyst")),
    db: Session = Depends(require_db),
    settings: Settings = Depends(get_settings),
) -> WazuhSyncResponse:
    """Incrementally pull Wazuh agents, alerts, FIM/auth events, and CVEs."""
    return WazuhConnectorService().sync_live(
        db,
        organization_id=ctx.organization.id,
        actor_id=ctx.user_id,
        settings=settings,
        payload=payload,
        ip_address=request.client.host if request.client else None,
    )


@router.post("/integrations/wazuh/import-sample", response_model=WazuhSyncResponse)
def import_wazuh_sample(
    request: Request,
    ctx: OrgContext = Depends(require_roles("administrator", "soc_analyst")),
    db: Session = Depends(require_db),
) -> WazuhSyncResponse:
    """Import offline Wazuh sample alerts fallback labeled cleanly as imported telemetry."""
    return WazuhConnectorService().import_sample_fallback(
        db,
        organization_id=ctx.organization.id,
        actor_id=ctx.user_id,
        ip_address=request.client.host if request.client else None,
    )


@router.post("/integrations/snort/ingest", response_model=SnortSyncResponse)
def ingest_snort_alerts(
    request: Request,
    payload: SnortIngestRequest,
    ctx: OrgContext = Depends(require_roles("administrator", "soc_analyst")),
    db: Session = Depends(require_db),
) -> SnortSyncResponse:
    """Ingest Snort JSON or fast-alert records using configured severity mapping."""
    return SnortConnectorService().ingest_logs(
        db,
        organization_id=ctx.organization.id,
        actor_id=ctx.user_id,
        raw_content=payload.raw_content,
        ingest_source_type=payload.ingest_source_type,
        sync_mode="manual_ingest",
        ip_address=request.client.host if request.client else None,
    )


@router.post("/integrations/snort/import-sample", response_model=SnortSyncResponse)
def import_snort_sample(
    request: Request,
    ctx: OrgContext = Depends(require_roles("administrator", "soc_analyst")),
    db: Session = Depends(require_db),
) -> SnortSyncResponse:
    """Import offline Snort sample alerts fallback labeled cleanly as imported telemetry."""
    return SnortConnectorService().import_sample_fallback(
        db,
        organization_id=ctx.organization.id,
        actor_id=ctx.user_id,
        ip_address=request.client.host if request.client else None,
    )


@router.get("/integrations/vulnerabilities", response_model=list[VulnerabilityFindingOut])
def list_vulnerability_findings(
    ctx: OrgContext = Depends(get_org_context),
    db: Session = Depends(require_db),
) -> list[VulnerabilityFindingOut]:
    """List vulnerability findings synced from Wazuh or security scanners."""
    rows = db.execute(
        select(VulnerabilityFinding, Asset.hostname)
        .outerjoin(Asset, VulnerabilityFinding.asset_id == Asset.id)
        .where(VulnerabilityFinding.organization_id == ctx.organization.id)
        .order_by(VulnerabilityFinding.discovered_at.desc())
        .limit(100)
    ).all()
    return [
        VulnerabilityFindingOut(
            id=vuln.id,
            asset_id=vuln.asset_id,
            hostname=hostname,
            cve_id=vuln.cve_id,
            package_name=vuln.package_name,
            cvss_score=vuln.cvss_score,
            severity=vuln.severity,
            status=vuln.status,
            discovered_by=vuln.discovered_by,
            discovered_at=vuln.discovered_at,
        )
        for vuln, hostname in rows
    ]


@router.get("/network/overview", response_model=NetworkOverviewResponse)
def get_network_monitoring_overview(
    dataset_mode: Literal["live", "demo"] = Query(default="live"),
    ctx: OrgContext = Depends(get_org_context),
    db: Session = Depends(require_db),
) -> NetworkOverviewResponse:
    """Return DB-derived network monitoring, sensor health, and observed asset topology."""
    return build_network_overview(
        db,
        organization_id=ctx.organization.id,
        dataset_mode=dataset_mode,
    )
