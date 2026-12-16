"""Snort IDS ingestion service with configurable severity mapping and sample fallback."""

from __future__ import annotations

from pathlib import Path
from typing import Dict, Literal
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.adapters.base import SeverityLiteral
from app.adapters.snort_adapter import DEFAULT_SNORT_PRIORITY_MAP, parse_snort_logs
from app.models.soc import Agent
from app.schemas.integrations import SnortSyncResponse
from app.services.audit_service import record_audit_event
from app.services.event_service import ingest_normalized_events
from app.services.wazuh_service import (
    _count_alerts_and_incidents,
    _record_sync_log,
    _update_integration_stats,
    get_or_create_integration_setting,
)

SNORT_SAMPLE_JSON_PATH = (
    Path(__file__).resolve().parents[3]
    / "security-lab"
    / "sample-logs"
    / "snort_sample_alerts.json"
)


class SnortConnectorService:
    """Handles structured Snort JSON / fast-alert ingestion and offline sample fallback."""

    def ingest_logs(
        self,
        db: Session,
        *,
        organization_id: UUID,
        actor_id: UUID,
        raw_content: str,
        ingest_source_type: Literal["live", "imported"] = "live",
        sync_mode: Literal["manual_ingest", "sample_fallback"] = "manual_ingest",
        ip_address: str | None = None,
    ) -> SnortSyncResponse:
        """Parse Snort alerts with org priority mapping and store deduplicated events."""
        setting = get_or_create_integration_setting(db, organization_id, "snort")
        configured_map = (setting.config or {}).get("severity_mapping")
        severity_map: Dict[str, SeverityLiteral] = {
            **DEFAULT_SNORT_PRIORITY_MAP,
            **(configured_map if isinstance(configured_map, dict) else {}),
        }

        try:
            normalized = parse_snort_logs(raw_content, severity_map=severity_map)
        except Exception as exc:
            err = f"Failed to parse Snort alerts: {exc}"
            _update_integration_stats(
                setting,
                status_str="error",
                sync_mode=sync_mode,
                tls_mode="not_applicable",
                error_message=err,
            )
            _record_sync_log(
                db,
                organization_id=organization_id,
                provider="snort",
                sync_mode=sync_mode,
                status_str="error",
                actor_id=actor_id,
                error_message=err,
            )
            db.commit()
            return SnortSyncResponse(
                status="error",
                sync_mode=sync_mode,
                applied_severity_map=severity_map,
                message="Snort alert parsing failed.",
                error_message=err,
            )

        alerts_before, incidents_before = _count_alerts_and_incidents(db, organization_id)
        ingest_res = ingest_normalized_events(
            db,
            organization_id=organization_id,
            fmt="snort",
            normalized_events=normalized,
            ingest_source_type=ingest_source_type,
        )
        alerts_after, incidents_after = _count_alerts_and_incidents(db, organization_id)
        alerts_created = max(0, alerts_after - alerts_before)
        incidents_created = max(0, incidents_after - incidents_before)

        # Register or heartbeat the live Snort sensor when live telemetry is ingested
        if ingest_source_type == "live" and normalized:
            sensor_name = normalized[0].hostname or "snort-sensor"
            existing_sensor = db.scalar(
                select(Agent).where(
                    Agent.organization_id == organization_id,
                    Agent.external_agent_id == f"snort:{sensor_name}",
                )
            )
            if existing_sensor is None:
                db.add(
                    Agent(
                        organization_id=organization_id,
                        agent_name=sensor_name[:255],
                        agent_type="snort",
                        external_agent_id=f"snort:{sensor_name}"[:120],
                        version="Snort 3",
                        status="online",
                        last_heartbeat_at=normalized[-1].occurred_at,
                        metadata_json={"mode": "ids_sensor", "ingest_source_type": "live"},
                    )
                )
            else:
                existing_sensor.status = "online"
                existing_sensor.last_heartbeat_at = normalized[-1].occurred_at
                db.add(existing_sensor)

        _update_integration_stats(
            setting,
            status_str="healthy" if ingest_source_type == "live" else "configured",
            sync_mode=sync_mode,
            tls_mode="not_applicable",
            events_received=len(normalized),
            events_inserted=ingest_res.inserted_count,
            duplicates_skipped=ingest_res.duplicate_count,
            error_message=None,
            extra={"severity_mapping": severity_map},
        )
        _record_sync_log(
            db,
            organization_id=organization_id,
            provider="snort",
            sync_mode=sync_mode,
            status_str="success",
            actor_id=actor_id,
            events_received=len(normalized),
            events_inserted=ingest_res.inserted_count,
            duplicates_skipped=ingest_res.duplicate_count,
            details={"ingest_source_type": ingest_source_type},
        )
        db.commit()

        record_audit_event(
            db,
            organization_id=organization_id,
            actor_id=actor_id,
            action=(
                "SNORT_SAMPLE_IMPORTED"
                if sync_mode == "sample_fallback"
                else "SNORT_ALERTS_INGESTED"
            ),
            resource_type="integration_setting",
            resource_id=setting.id,
            ip_address=ip_address,
            metadata={
                "events_received": len(normalized),
                "events_inserted": ingest_res.inserted_count,
                "duplicates_skipped": ingest_res.duplicate_count,
                "ingest_source_type": ingest_source_type,
            },
        )

        return SnortSyncResponse(
            status="success",
            sync_mode=sync_mode,
            events_received=len(normalized),
            events_inserted=ingest_res.inserted_count,
            duplicates_skipped=ingest_res.duplicate_count,
            alerts_created=alerts_created,
            incidents_created=incidents_created,
            applied_severity_map=severity_map,
            message=(
                f"Processed {len(normalized)} Snort alerts: "
                f"{ingest_res.inserted_count} inserted, "
                f"{ingest_res.duplicate_count} duplicates skipped."
            ),
        )

    def import_sample_fallback(
        self,
        db: Session,
        *,
        organization_id: UUID,
        actor_id: UUID,
        ip_address: str | None = None,
    ) -> SnortSyncResponse:
        """Load bundled Snort sample alert log cleanly tagged as imported."""
        if not SNORT_SAMPLE_JSON_PATH.is_file():
            raise FileNotFoundError(
                f"Bundled Snort sample log file missing: {SNORT_SAMPLE_JSON_PATH}"
            )
        raw_content = SNORT_SAMPLE_JSON_PATH.read_text(encoding="utf-8")
        return self.ingest_logs(
            db,
            organization_id=organization_id,
            actor_id=actor_id,
            raw_content=raw_content,
            ingest_source_type="imported",
            sync_mode="sample_fallback",
            ip_address=ip_address,
        )
