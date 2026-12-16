"""Server-side Wazuh SIEM Indexer and Manager API connector with strict TLS verification."""

from __future__ import annotations

import json
import ssl
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Tuple
from urllib.parse import quote
from uuid import UUID

import httpx
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.adapters.base import normalize_ip, normalize_severity, normalize_timestamp
from app.adapters.wazuh_adapter import parse_wazuh_logs, wazuh_record_to_normalized
from app.core.config import Settings
from app.models.soc import (
    Agent,
    Alert,
    Asset,
    Incident,
    IntegrationSetting,
    IntegrationSyncLog,
    VulnerabilityFinding,
)
from app.schemas.integrations import WazuhSyncRequest, WazuhSyncResponse
from app.services.audit_service import record_audit_event
from app.services.event_service import ingest_normalized_events

PLACEHOLDER_VALUES = {
    "",
    "your_readonly_username",
    "your_password",
    "your_api_username",
    "your_api_password",
    "path_to_trusted_ca_certificate",
}

WAZUH_AGENT_STATUS_MAP = {
    "active": "online",
    "disconnected": "offline",
    "never_connected": "offline",
    "pending": "degraded",
}

SAMPLE_LOG_PATH = (
    Path(__file__).resolve().parents[3]
    / "security-lab"
    / "sample-logs"
    / "wazuh_sample_alerts.json"
)


def _is_real_value(value: str | None) -> bool:
    return bool(value and value.strip() and value.strip() not in PLACEHOLDER_VALUES)


def _count_alerts_and_incidents(db: Session, organization_id: UUID) -> Tuple[int, int]:
    """Count current alerts and incidents for accurate correlation delta reporting."""
    alerts = int(
        db.scalar(select(func.count(Alert.id)).where(Alert.organization_id == organization_id)) or 0
    )
    incidents = int(
        db.scalar(
            select(func.count(Incident.id)).where(Incident.organization_id == organization_id)
        )
        or 0
    )
    return alerts, incidents


def resolve_tls_verify(ca_cert_path: str | None) -> Tuple[bool | ssl.SSLContext, str]:
    """Build strict TLS verification parameter (custom CA bundle or system CA store)."""
    if _is_real_value(ca_cert_path):
        resolved = Path(str(ca_cert_path)).expanduser()
        if not resolved.is_file():
            raise FileNotFoundError(
                f"Configured WAZUH_CA_CERT file does not exist or is unreadable: {resolved}"
            )
        ctx = ssl.create_default_context(cafile=str(resolved))
        return ctx, "custom_ca"
    return True, "system_ca"


def create_httpx_client(verify: bool | ssl.SSLContext, timeout: float = 12.0) -> httpx.Client:
    """Create httpx.Client with strict TLS verification enabled."""
    if verify is False:
        raise ValueError("TLS certificate verification cannot be disabled.")
    return httpx.Client(verify=verify, timeout=timeout)


def get_or_create_integration_setting(
    db: Session,
    organization_id: UUID,
    provider: str,
    default_endpoint: str | None = None,
) -> IntegrationSetting:
    """Fetch existing IntegrationSetting or initialize a safe default record."""
    row = db.scalar(
        select(IntegrationSetting).where(
            IntegrationSetting.organization_id == organization_id,
            IntegrationSetting.provider == provider,
        )
    )
    if row is None:
        row = IntegrationSetting(
            organization_id=organization_id,
            provider=provider,
            endpoint_url=default_endpoint,
            is_enabled=bool(default_endpoint),
            config={
                "polling_interval_seconds": 60,
                "stats": {
                    "events_received": 0,
                    "events_inserted": 0,
                    "duplicates_skipped": 0,
                    "agents_synced": 0,
                    "vulnerabilities_synced": 0,
                },
            },
        )
        db.add(row)
        db.flush()
    return row


def _extract_server_jwt(auth_resp: httpx.Response) -> str:
    auth_resp.raise_for_status()
    body = auth_resp.text.strip()
    if body.startswith("{"):
        parsed = auth_resp.json()
        token = (parsed.get("data") or {}).get("token") if isinstance(parsed, dict) else None
        if isinstance(token, str) and token:
            return token
    if body and "." in body:
        return body
    raise ValueError("Wazuh Server API did not return a valid JWT token.")


def _upsert_asset_and_agent(
    db: Session,
    *,
    organization_id: UUID,
    ext_id: str,
    name: str,
    ip_addr: str | None,
    os_name: str | None,
    version: str | None,
    raw_status: str,
    last_keep_alive: datetime | None,
) -> Agent:
    normalized_ip = normalize_ip(ip_addr) or "192.0.2.1"
    asset = db.scalar(
        select(Asset).where(
            Asset.organization_id == organization_id,
            Asset.hostname == name,
        )
    )
    if asset is None and ip_addr:
        asset = db.scalar(
            select(Asset).where(
                Asset.organization_id == organization_id,
                Asset.ip_address == normalized_ip,
            )
        )
    if asset is None:
        asset = Asset(
            organization_id=organization_id,
            hostname=name[:255],
            ip_address=normalized_ip,
            os_family=os_name[:120] if os_name else None,
            asset_type="server",
            criticality="medium",
            status="active",
        )
        db.add(asset)
        db.flush()
    elif os_name and not asset.os_family:
        asset.os_family = os_name[:120]

    mapped_status = WAZUH_AGENT_STATUS_MAP.get(raw_status.lower(), "degraded")
    agent = db.scalar(
        select(Agent).where(
            Agent.organization_id == organization_id,
            Agent.external_agent_id == ext_id,
        )
    )
    if agent is None:
        agent = Agent(
            organization_id=organization_id,
            asset_id=asset.id,
            agent_name=name[:255],
            agent_type="wazuh",
            external_agent_id=ext_id[:120],
            version=version[:64] if version else None,
            status=mapped_status,
            last_heartbeat_at=last_keep_alive,
            metadata_json={
                "os_name": os_name,
                "ip_address": normalized_ip,
                "wazuh_status": raw_status,
            },
        )
        db.add(agent)
    else:
        agent.asset_id = asset.id
        agent.agent_name = name[:255]
        agent.version = version[:64] if version else agent.version
        agent.status = mapped_status
        if last_keep_alive:
            agent.last_heartbeat_at = last_keep_alive
        agent.metadata_json = {
            **(agent.metadata_json or {}),
            "os_name": os_name,
            "ip_address": normalized_ip,
            "wazuh_status": raw_status,
        }
        db.add(agent)
    db.flush()
    return agent


def _upsert_vulnerability_finding(
    db: Session,
    *,
    organization_id: UUID,
    asset_id: UUID | None,
    cve_id: str,
    package_name: str | None,
    cvss_score: float | None,
    severity: str,
    discovered_at: datetime,
    discovered_by: str = "wazuh",
) -> None:
    clean_cve = cve_id.strip()[:64]
    if not clean_cve:
        return
    existing = db.scalar(
        select(VulnerabilityFinding).where(
            VulnerabilityFinding.organization_id == organization_id,
            VulnerabilityFinding.asset_id == asset_id,
            VulnerabilityFinding.cve_id == clean_cve,
        )
    )
    norm_sev = normalize_severity(severity)
    if existing is None:
        db.add(
            VulnerabilityFinding(
                organization_id=organization_id,
                asset_id=asset_id,
                cve_id=clean_cve,
                package_name=package_name[:255] if package_name else None,
                cvss_score=cvss_score,
                severity=norm_sev,
                status="open",
                discovered_by=discovered_by,
                discovered_at=discovered_at,
            )
        )
    else:
        if package_name:
            existing.package_name = package_name[:255]
        if cvss_score is not None:
            existing.cvss_score = cvss_score
        existing.severity = norm_sev
        db.add(existing)


def _update_integration_stats(
    setting: IntegrationSetting,
    *,
    status_str: str,
    sync_mode: str,
    tls_mode: str,
    events_received: int = 0,
    events_inserted: int = 0,
    duplicates_skipped: int = 0,
    agents_synced: int = 0,
    vulnerabilities_synced: int = 0,
    cursor_ts: datetime | None = None,
    error_message: str | None = None,
    extra: Dict[str, Any] | None = None,
) -> None:
    cfg = dict(setting.config or {})
    prev_stats = dict(cfg.get("stats") or {})
    cfg["stats"] = {
        "events_received": int(prev_stats.get("events_received", 0)) + events_received,
        "events_inserted": int(prev_stats.get("events_inserted", 0)) + events_inserted,
        "duplicates_skipped": int(prev_stats.get("duplicates_skipped", 0)) + duplicates_skipped,
        "agents_synced": max(int(prev_stats.get("agents_synced", 0)), agents_synced),
        "vulnerabilities_synced": int(prev_stats.get("vulnerabilities_synced", 0))
        + vulnerabilities_synced,
    }
    cfg["last_status"] = status_str
    cfg["last_sync_mode"] = sync_mode
    cfg["last_sync_at"] = datetime.now(timezone.utc).isoformat()
    cfg["last_error"] = error_message
    cfg["tls_mode"] = tls_mode
    if cursor_ts is not None:
        cfg["last_cursor_ts"] = cursor_ts.isoformat()
    if extra:
        cfg.update(extra)
    setting.config = cfg


def _record_sync_log(
    db: Session,
    *,
    organization_id: UUID,
    provider: str,
    sync_mode: str,
    status_str: str,
    actor_id: UUID | None,
    events_received: int = 0,
    events_inserted: int = 0,
    duplicates_skipped: int = 0,
    agents_synced: int = 0,
    vulnerabilities_synced: int = 0,
    cursor_timestamp: datetime | None = None,
    error_message: str | None = None,
    details: Dict[str, Any] | None = None,
) -> IntegrationSyncLog:
    row = IntegrationSyncLog(
        organization_id=organization_id,
        provider=provider,
        sync_mode=sync_mode,
        status=status_str,
        events_received=events_received,
        events_inserted=events_inserted,
        duplicates_skipped=duplicates_skipped,
        agents_synced=agents_synced,
        vulnerabilities_synced=vulnerabilities_synced,
        cursor_timestamp=cursor_timestamp,
        error_message=error_message,
        details=details or {},
        triggered_by=actor_id,
    )
    db.add(row)
    db.flush()
    return row


class WazuhConnectorService:
    """Orchestrates Wazuh Server API, Indexer API, TLS CA validation, and sample fallback."""

    @staticmethod
    def is_indexer_configured(settings: Settings) -> bool:
        return bool(
            _is_real_value(settings.WAZUH_INDEXER_URL)
            and _is_real_value(settings.WAZUH_INDEXER_USERNAME)
            and _is_real_value(settings.WAZUH_INDEXER_PASSWORD)
        )

    @staticmethod
    def is_server_api_configured(settings: Settings) -> bool:
        return bool(
            _is_real_value(settings.WAZUH_API_URL)
            and _is_real_value(settings.WAZUH_API_USERNAME)
            and _is_real_value(settings.WAZUH_API_PASSWORD)
        )

    def test_connection(
        self,
        db: Session,
        *,
        organization_id: UUID,
        actor_id: UUID,
        settings: Settings,
        ip_address: str | None = None,
    ) -> WazuhSyncResponse:
        """Verify Indexer BasicAuth, Server API JWT auth, and TLS CA certificate health."""
        setting = get_or_create_integration_setting(
            db, organization_id, "wazuh", settings.WAZUH_INDEXER_URL
        )
        indexer_ok = self.is_indexer_configured(settings)
        api_ok = self.is_server_api_configured(settings)

        if not indexer_ok and not api_ok:
            msg = (
                "Wazuh credentials are not yet configured in backend/.env. "
                "Add WAZUH_INDEXER_* and WAZUH_API_* credentials or use sample fallback."
            )
            _update_integration_stats(
                setting,
                status_str="not_configured",
                sync_mode="health_check",
                tls_mode="custom_ca" if _is_real_value(settings.WAZUH_CA_CERT) else "system_ca",
                error_message=msg,
            )
            _record_sync_log(
                db,
                organization_id=organization_id,
                provider="wazuh",
                sync_mode="health_check",
                status_str="error",
                actor_id=actor_id,
                error_message=msg,
            )
            db.commit()
            return WazuhSyncResponse(
                status="error",
                sync_mode="health_check",
                indexer_status="not_configured",
                server_api_status="not_configured",
                tls_mode="custom_ca" if _is_real_value(settings.WAZUH_CA_CERT) else "system_ca",
                message=msg,
                error_message=msg,
            )

        try:
            verify, tls_mode = resolve_tls_verify(settings.WAZUH_CA_CERT)
        except FileNotFoundError as exc:
            err = str(exc)
            _update_integration_stats(
                setting,
                status_str="error",
                sync_mode="health_check",
                tls_mode="custom_ca",
                error_message=err,
            )
            _record_sync_log(
                db,
                organization_id=organization_id,
                provider="wazuh",
                sync_mode="health_check",
                status_str="error",
                actor_id=actor_id,
                error_message=err,
            )
            db.commit()
            return WazuhSyncResponse(
                status="error",
                sync_mode="health_check",
                indexer_status="tls_error",
                server_api_status="tls_error",
                tls_mode="custom_ca",
                message="TLS CA certificate validation failed.",
                error_message=err,
            )

        indexer_status = "not_configured"
        server_status = "not_configured"
        errors: List[str] = []
        details: Dict[str, Any] = {}

        try:
            with create_httpx_client(verify=verify) as client:
                if indexer_ok and settings.WAZUH_INDEXER_URL:
                    try:
                        base_idx = settings.WAZUH_INDEXER_URL.rstrip("/")
                        r = client.get(
                            f"{base_idx}/_cluster/health",
                            auth=(
                                settings.WAZUH_INDEXER_USERNAME or "",
                                settings.WAZUH_INDEXER_PASSWORD or "",
                            ),
                        )
                        r.raise_for_status()
                        cluster = r.json() if r.text.strip().startswith("{") else {}
                        indexer_status = f"healthy ({cluster.get('status', 'ok')})"
                        details["indexer_cluster"] = cluster.get("cluster_name")
                    except (httpx.HTTPError, ValueError) as exc:
                        indexer_status = "error"
                        errors.append(f"Indexer error: {exc}")

                if api_ok and settings.WAZUH_API_URL:
                    try:
                        base_api = settings.WAZUH_API_URL.rstrip("/")
                        auth_r = client.post(
                            f"{base_api}/security/user/authenticate?raw=true",
                            auth=(
                                settings.WAZUH_API_USERNAME or "",
                                settings.WAZUH_API_PASSWORD or "",
                            ),
                        )
                        token = _extract_server_jwt(auth_r)
                        info_r = client.get(
                            f"{base_api}/manager/info",
                            headers={"Authorization": f"Bearer {token}"},
                        )
                        info_r.raise_for_status()
                        server_status = "healthy"
                        info_json = info_r.json() if info_r.text.strip().startswith("{") else {}
                        items = (info_json.get("data") or {}).get("affected_items") or []
                        if items:
                            details["manager_version"] = items[0].get("version")
                    except (httpx.HTTPError, ValueError) as exc:
                        server_status = "error"
                        errors.append(f"Server API error: {exc}")
        except ssl.SSLError as exc:
            errors.append(f"TLS verification failed: {exc}")

        overall = (
            "success"
            if not errors
            else (
                "partial" if "healthy" in indexer_status or server_status == "healthy" else "error"
            )
        )
        err_msg = "; ".join(errors) if errors else None
        _update_integration_stats(
            setting,
            status_str="healthy" if overall == "success" else "error",
            sync_mode="health_check",
            tls_mode=tls_mode,
            error_message=err_msg,
            extra=details,
        )
        _record_sync_log(
            db,
            organization_id=organization_id,
            provider="wazuh",
            sync_mode="health_check",
            status_str=overall,
            actor_id=actor_id,
            error_message=err_msg,
            details={
                "indexer_status": indexer_status,
                "server_api_status": server_status,
                **details,
            },
        )
        db.commit()

        record_audit_event(
            db,
            organization_id=organization_id,
            actor_id=actor_id,
            action="WAZUH_CONNECTION_TESTED",
            resource_type="integration_setting",
            resource_id=setting.id,
            ip_address=ip_address,
            metadata={"status": overall, "tls_mode": tls_mode},
        )

        return WazuhSyncResponse(
            status=overall,
            sync_mode="health_check",
            indexer_status=indexer_status,
            server_api_status=server_status,
            tls_mode=tls_mode,
            message=(
                "Wazuh Indexer and Server API connection verified with TLS."
                if overall == "success"
                else "Wazuh connection check reported errors."
            ),
            error_message=err_msg,
        )

    def sync_live(
        self,
        db: Session,
        *,
        organization_id: UUID,
        actor_id: UUID,
        settings: Settings,
        payload: WazuhSyncRequest,
        ip_address: str | None = None,
    ) -> WazuhSyncResponse:
        """Incrementally pull agents, security/FIM/auth alerts, and vulnerabilities from Wazuh."""
        setting = get_or_create_integration_setting(
            db, organization_id, "wazuh", settings.WAZUH_INDEXER_URL
        )
        indexer_ok = self.is_indexer_configured(settings)
        api_ok = self.is_server_api_configured(settings)

        if not indexer_ok and not api_ok:
            msg = (
                "Wazuh live connectors are not configured. "
                "Configure WAZUH_* env vars or import sample logs."
            )
            _record_sync_log(
                db,
                organization_id=organization_id,
                provider="wazuh",
                sync_mode="live_api",
                status_str="error",
                actor_id=actor_id,
                error_message=msg,
            )
            db.commit()
            return WazuhSyncResponse(
                status="error",
                sync_mode="live_api",
                indexer_status="not_configured",
                server_api_status="not_configured",
                tls_mode="system_ca",
                message=msg,
                error_message=msg,
            )

        try:
            verify, tls_mode = resolve_tls_verify(settings.WAZUH_CA_CERT)
        except FileNotFoundError as exc:
            err = str(exc)
            _update_integration_stats(
                setting,
                status_str="error",
                sync_mode="live_api",
                tls_mode="custom_ca",
                error_message=err,
            )
            _record_sync_log(
                db,
                organization_id=organization_id,
                provider="wazuh",
                sync_mode="live_api",
                status_str="error",
                actor_id=actor_id,
                error_message=err,
            )
            db.commit()
            return WazuhSyncResponse(
                status="error",
                sync_mode="live_api",
                indexer_status="tls_error",
                server_api_status="tls_error",
                tls_mode="custom_ca",
                message="Wazuh TLS CA verification setup failed.",
                error_message=err,
            )

        existing_cursor_raw = payload.since_timestamp or (setting.config or {}).get(
            "last_cursor_ts"
        )
        cursor_dt = (
            existing_cursor_raw
            if isinstance(existing_cursor_raw, datetime)
            else (normalize_timestamp(existing_cursor_raw) if existing_cursor_raw else None)
        )

        agents_synced = 0
        vulns_synced = 0
        events_received = 0
        events_inserted = 0
        duplicates_skipped = 0
        alerts_created = 0
        incidents_created = 0
        indexer_status = "not_configured"
        server_status = "not_configured"
        errors: List[str] = []
        newest_cursor = cursor_dt
        synced_agent_map: Dict[str, UUID] = {}

        with create_httpx_client(verify=verify) as client:
            if api_ok and settings.WAZUH_API_URL:
                try:
                    base_api = settings.WAZUH_API_URL.rstrip("/")
                    auth_r = client.post(
                        f"{base_api}/security/user/authenticate?raw=true",
                        auth=(
                            settings.WAZUH_API_USERNAME or "",
                            settings.WAZUH_API_PASSWORD or "",
                        ),
                    )
                    token = _extract_server_jwt(auth_r)
                    headers = {"Authorization": f"Bearer {token}"}
                    server_status = "healthy"

                    if payload.sync_agents:
                        agents_r = client.get(f"{base_api}/agents?limit=500", headers=headers)
                        agents_r.raise_for_status()
                        items = (agents_r.json().get("data") or {}).get("affected_items") or []
                        for item in items:
                            ext_id = str(item.get("id") or "").strip()
                            if not ext_id:
                                continue
                            os_info = item.get("os") if isinstance(item.get("os"), dict) else {}
                            keep_alive_raw = item.get("lastKeepAlive")
                            keep_alive = (
                                normalize_timestamp(keep_alive_raw) if keep_alive_raw else None
                            )
                            agent = _upsert_asset_and_agent(
                                db,
                                organization_id=organization_id,
                                ext_id=ext_id,
                                name=str(item.get("name") or f"wazuh-agent-{ext_id}"),
                                ip_addr=item.get("ip"),
                                os_name=os_info.get("name"),
                                version=item.get("version"),
                                raw_status=str(item.get("status") or "active"),
                                last_keep_alive=keep_alive,
                            )
                            if agent.asset_id:
                                synced_agent_map[ext_id] = agent.asset_id
                            agents_synced += 1

                    if payload.sync_vulnerabilities and synced_agent_map:
                        for ext_id, asset_uuid in list(synced_agent_map.items())[:25]:
                            try:
                                safe_agent = quote(ext_id, safe="")
                                vuln_r = client.get(
                                    f"{base_api}/vulnerability/{safe_agent}?limit=100",
                                    headers=headers,
                                )
                                if vuln_r.status_code == 404:
                                    continue
                                vuln_r.raise_for_status()
                                v_items = (vuln_r.json().get("data") or {}).get(
                                    "affected_items"
                                ) or []
                                for v in v_items:
                                    cve = v.get("cve")
                                    if not cve:
                                        continue
                                    _upsert_vulnerability_finding(
                                        db,
                                        organization_id=organization_id,
                                        asset_id=asset_uuid,
                                        cve_id=str(cve),
                                        package_name=v.get("name"),
                                        cvss_score=float(v["cvss3_score"])
                                        if v.get("cvss3_score") is not None
                                        else None,
                                        severity=str(v.get("severity") or "medium"),
                                        discovered_at=normalize_timestamp(v.get("detection_time")),
                                    )
                                    vulns_synced += 1
                            except (httpx.HTTPError, ValueError):
                                continue
                except (httpx.HTTPError, ValueError, ssl.SSLError) as exc:
                    server_status = "error"
                    errors.append(f"Server API sync error: {exc}")

            if indexer_ok and settings.WAZUH_INDEXER_URL:
                try:
                    base_idx = settings.WAZUH_INDEXER_URL.rstrip("/")
                    idx_auth = (
                        settings.WAZUH_INDEXER_USERNAME or "",
                        settings.WAZUH_INDEXER_PASSWORD or "",
                    )
                    query_body: Dict[str, Any] = {
                        "size": payload.max_events,
                        "sort": [{"@timestamp": {"order": "asc"}}],
                    }
                    if cursor_dt is not None:
                        query_body["query"] = {
                            "range": {
                                "@timestamp": {"gt": cursor_dt.astimezone(timezone.utc).isoformat()}
                            }
                        }
                    else:
                        query_body["query"] = {"match_all": {}}

                    search_r = client.post(
                        f"{base_idx}/wazuh-alerts-*/_search",
                        auth=idx_auth,
                        json=query_body,
                    )
                    search_r.raise_for_status()
                    indexer_status = "healthy"
                    hits = ((search_r.json().get("hits") or {}).get("hits")) or []
                    normalized = [
                        wazuh_record_to_normalized(hit, idx)
                        for idx, hit in enumerate(hits, start=1)
                        if isinstance(hit, dict)
                    ]
                    events_received = len(normalized)
                    if normalized:
                        alerts_before, incidents_before = _count_alerts_and_incidents(
                            db, organization_id
                        )
                        ingest_res = ingest_normalized_events(
                            db,
                            organization_id=organization_id,
                            fmt="wazuh",
                            normalized_events=normalized,
                            ingest_source_type="live",
                        )
                        alerts_after, incidents_after = _count_alerts_and_incidents(
                            db, organization_id
                        )
                        events_inserted = ingest_res.inserted_count
                        duplicates_skipped = ingest_res.duplicate_count
                        alerts_created = max(0, alerts_after - alerts_before)
                        incidents_created = max(0, incidents_after - incidents_before)
                        newest_cursor = max(ev.occurred_at for ev in normalized)

                    for hit in hits:
                        src_doc = (
                            hit.get("_source") if isinstance(hit.get("_source"), dict) else hit
                        )
                        vuln_block = src_doc.get("vulnerability")
                        if isinstance(vuln_block, dict) and vuln_block.get("cve"):
                            agent_info = (
                                src_doc.get("agent")
                                if isinstance(src_doc.get("agent"), dict)
                                else {}
                            )
                            ext_id = str(agent_info.get("id") or "")
                            pkg = (
                                vuln_block.get("package")
                                if isinstance(vuln_block.get("package"), dict)
                                else {}
                            )
                            cvss3 = (
                                ((vuln_block.get("cvss") or {}).get("cvss3") or {})
                                if isinstance(vuln_block.get("cvss"), dict)
                                else {}
                            )
                            _upsert_vulnerability_finding(
                                db,
                                organization_id=organization_id,
                                asset_id=synced_agent_map.get(ext_id),
                                cve_id=str(vuln_block["cve"]),
                                package_name=pkg.get("name"),
                                cvss_score=float(cvss3["base_score"])
                                if cvss3.get("base_score") is not None
                                else None,
                                severity=str(vuln_block.get("severity") or "medium"),
                                discovered_at=normalize_timestamp(
                                    src_doc.get("@timestamp") or src_doc.get("timestamp")
                                ),
                            )
                            vulns_synced += 1
                except (httpx.HTTPError, ValueError, ssl.SSLError) as exc:
                    indexer_status = "error"
                    errors.append(f"Indexer sync error: {exc}")

        overall = (
            "success"
            if not errors
            else ("partial" if events_inserted > 0 or agents_synced > 0 else "error")
        )
        err_msg = "; ".join(errors) if errors else None
        _update_integration_stats(
            setting,
            status_str="healthy" if overall == "success" else "error",
            sync_mode="live_api",
            tls_mode=tls_mode,
            events_received=events_received,
            events_inserted=events_inserted,
            duplicates_skipped=duplicates_skipped,
            agents_synced=agents_synced,
            vulnerabilities_synced=vulns_synced,
            cursor_ts=newest_cursor,
            error_message=err_msg,
        )
        _record_sync_log(
            db,
            organization_id=organization_id,
            provider="wazuh",
            sync_mode="live_api",
            status_str=overall,
            actor_id=actor_id,
            events_received=events_received,
            events_inserted=events_inserted,
            duplicates_skipped=duplicates_skipped,
            agents_synced=agents_synced,
            vulnerabilities_synced=vulns_synced,
            cursor_timestamp=newest_cursor,
            error_message=err_msg,
            details={"indexer_status": indexer_status, "server_api_status": server_status},
        )
        db.commit()

        record_audit_event(
            db,
            organization_id=organization_id,
            actor_id=actor_id,
            action="WAZUH_LIVE_SYNC",
            resource_type="integration_setting",
            resource_id=setting.id,
            ip_address=ip_address,
            metadata={
                "status": overall,
                "events_inserted": events_inserted,
                "duplicates_skipped": duplicates_skipped,
                "agents_synced": agents_synced,
                "vulnerabilities_synced": vulns_synced,
            },
        )

        return WazuhSyncResponse(
            status=overall,
            sync_mode="live_api",
            indexer_status=indexer_status,
            server_api_status=server_status,
            tls_mode=tls_mode,
            events_received=events_received,
            events_inserted=events_inserted,
            duplicates_skipped=duplicates_skipped,
            agents_synced=agents_synced,
            vulnerabilities_synced=vulns_synced,
            alerts_created=alerts_created,
            incidents_created=incidents_created,
            cursor_timestamp=newest_cursor,
            message=(
                f"Synchronized {events_inserted} live Wazuh events, {agents_synced} agents, "
                f"and {vulns_synced} vulnerabilities."
                if overall != "error"
                else "Wazuh synchronization failed."
            ),
            error_message=err_msg,
        )

    def import_sample_fallback(
        self,
        db: Session,
        *,
        organization_id: UUID,
        actor_id: UUID,
        ip_address: str | None = None,
    ) -> WazuhSyncResponse:
        """Import bundled offline Wazuh sample logs cleanly labeled as imported records."""
        if not SAMPLE_LOG_PATH.is_file():
            raise FileNotFoundError(f"Bundled Wazuh sample log file missing: {SAMPLE_LOG_PATH}")

        raw_text = SAMPLE_LOG_PATH.read_text(encoding="utf-8")
        records = json.loads(raw_text)
        normalized = parse_wazuh_logs(raw_text)

        alerts_before, incidents_before = _count_alerts_and_incidents(db, organization_id)
        ingest_res = ingest_normalized_events(
            db,
            organization_id=organization_id,
            fmt="wazuh",
            normalized_events=normalized,
            ingest_source_type="imported",
        )
        alerts_after, incidents_after = _count_alerts_and_incidents(db, organization_id)
        alerts_created = max(0, alerts_after - alerts_before)
        incidents_created = max(0, incidents_after - incidents_before)

        vulns_synced = 0
        for rec in records if isinstance(records, list) else []:
            vuln = rec.get("vulnerability") if isinstance(rec, dict) else None
            if isinstance(vuln, dict) and vuln.get("cve"):
                pkg = vuln.get("package") if isinstance(vuln.get("package"), dict) else {}
                cvss3 = (
                    ((vuln.get("cvss") or {}).get("cvss3") or {})
                    if isinstance(vuln.get("cvss"), dict)
                    else {}
                )
                _upsert_vulnerability_finding(
                    db,
                    organization_id=organization_id,
                    asset_id=None,
                    cve_id=str(vuln["cve"]),
                    package_name=pkg.get("name"),
                    cvss_score=float(cvss3["base_score"])
                    if cvss3.get("base_score") is not None
                    else None,
                    severity=str(vuln.get("severity") or "medium"),
                    discovered_at=normalize_timestamp(rec.get("timestamp")),
                )
                vulns_synced += 1

        setting = get_or_create_integration_setting(db, organization_id, "wazuh")
        _update_integration_stats(
            setting,
            status_str="configured",
            sync_mode="sample_fallback",
            tls_mode="system_ca",
            events_received=len(normalized),
            events_inserted=ingest_res.inserted_count,
            duplicates_skipped=ingest_res.duplicate_count,
            vulnerabilities_synced=vulns_synced,
            error_message=None,
        )
        _record_sync_log(
            db,
            organization_id=organization_id,
            provider="wazuh",
            sync_mode="sample_fallback",
            status_str="success",
            actor_id=actor_id,
            events_received=len(normalized),
            events_inserted=ingest_res.inserted_count,
            duplicates_skipped=ingest_res.duplicate_count,
            vulnerabilities_synced=vulns_synced,
            details={"sample_file": SAMPLE_LOG_PATH.name, "ingest_source_type": "imported"},
        )
        db.commit()

        record_audit_event(
            db,
            organization_id=organization_id,
            actor_id=actor_id,
            action="WAZUH_SAMPLE_IMPORTED",
            resource_type="integration_setting",
            resource_id=setting.id,
            ip_address=ip_address,
            metadata={
                "events_inserted": ingest_res.inserted_count,
                "duplicates_skipped": ingest_res.duplicate_count,
            },
        )

        return WazuhSyncResponse(
            status="success",
            sync_mode="sample_fallback",
            indexer_status="offline_sample_fallback",
            server_api_status="offline_sample_fallback",
            tls_mode="system_ca",
            events_received=len(normalized),
            events_inserted=ingest_res.inserted_count,
            duplicates_skipped=ingest_res.duplicate_count,
            vulnerabilities_synced=vulns_synced,
            alerts_created=alerts_created,
            incidents_created=incidents_created,
            message=(
                f"Imported {ingest_res.inserted_count} offline Wazuh sample records "
                f"({ingest_res.duplicate_count} duplicates skipped)."
            ),
        )
