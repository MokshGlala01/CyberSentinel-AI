"""Database-derived SIEM dashboard aggregation service."""

from collections import defaultdict
from datetime import timezone
from typing import Dict, List, Literal
from uuid import UUID

from sqlalchemy.orm import Session

from app.repositories.event_repository import SecurityEventRepository
from app.repositories.soc_repository import SocRepository
from app.schemas.dashboard import (
    DashboardMetricsResponse,
    EndpointSummaryOut,
    EventTrendPoint,
    SeverityCount,
)
from app.services.event_service import to_normalized_event_out


def build_dashboard_metrics(
    db: Session,
    *,
    organization_id: UUID,
    dataset_mode: Literal["live", "imported", "synthetic"] = "live",
) -> DashboardMetricsResponse:
    """Compute real DB-derived dashboard metrics strictly scoped by org and dataset mode."""
    event_repo = SecurityEventRepository(db)
    soc_repo = SocRepository(db)

    total_events = event_repo.count_total(organization_id, dataset_mode)
    severity_counts = event_repo.severity_counts(organization_id, dataset_mode)
    source_counts = event_repo.source_counts(organization_id, dataset_mode)
    recent_rows = event_repo.recent_events(organization_id, dataset_mode, limit=10)
    trend_samples = event_repo.events_for_trends(organization_id, dataset_mode)

    is_synthetic_filter = dataset_mode == "synthetic"
    critical_alerts = soc_repo.count_critical_open_alerts(
        organization_id, is_synthetic=is_synthetic_filter
    )
    incident_counts = soc_repo.count_incidents_by_status(
        organization_id, is_synthetic=is_synthetic_filter
    )
    active_incidents = (
        incident_counts["new"]
        + incident_counts["triaged"]
        + incident_counts["investigating"]
        + incident_counts["containment_proposed"]
        + incident_counts["open"]
        + incident_counts["contained"]
    )
    resolved_incidents = (
        incident_counts["resolved"]
        + incident_counts["closed"]
        + incident_counts["eradicated"]
    )
    assets = soc_repo.list_assets(organization_id, is_synthetic=is_synthetic_filter)
    monitored_endpoints = soc_repo.count_active_assets(
        organization_id, is_synthetic=is_synthetic_filter
    )

    # Calculate posture score transparently from DB counts
    penalty = (
        severity_counts["critical"] * 4
        + severity_counts["high"] * 2
        + critical_alerts * 3
        + active_incidents * 2
    )
    security_posture_score = max(10, min(100, 100 - min(penalty, 90)))

    # Bucket trends by UTC hour label
    buckets: Dict[str, Dict[str, int]] = defaultdict(lambda: {"total": 0, "crit_high": 0})
    for occurred_at, severity in trend_samples:
        dt = (
            occurred_at.replace(tzinfo=timezone.utc)
            if occurred_at.tzinfo is None
            else occurred_at.astimezone(timezone.utc)
        )
        label = dt.strftime("%m-%d %H:00")
        buckets[label]["total"] += 1
        if severity in {"critical", "high"}:
            buckets[label]["crit_high"] += 1

    sorted_bucket_keys = sorted(buckets.keys())[-12:]
    event_trends: List[EventTrendPoint] = [
        EventTrendPoint(
            bucket=key,
            total=buckets[key]["total"],
            critical_or_high=buckets[key]["crit_high"],
        )
        for key in sorted_bucket_keys
    ]

    is_realtime = dataset_mode == "live"
    if dataset_mode == "live":
        notice = (
            "Displaying database-backed live monitoring records. "
            "Imported and synthetic records are excluded."
        )
    elif dataset_mode == "imported":
        notice = (
            "Displaying imported log records (historical/offline analysis — "
            "not live real-time monitoring)."
        )
    else:
        notice = (
            "Displaying isolated synthetic demonstration events using RFC 5737 "
            "documentation IPs (not real-time monitoring)."
        )

    return DashboardMetricsResponse(
        organization_id=str(organization_id),
        dataset_mode=dataset_mode,
        is_realtime_monitoring=is_realtime,
        monitoring_notice=notice,
        total_events=total_events,
        critical_alerts=critical_alerts,
        active_incidents=active_incidents,
        resolved_incidents=resolved_incidents,
        monitored_endpoints=monitored_endpoints,
        security_posture_score=security_posture_score,
        severity_distribution=[
            SeverityCount(name="Critical", value=severity_counts["critical"]),
            SeverityCount(name="High", value=severity_counts["high"]),
            SeverityCount(name="Medium", value=severity_counts["medium"]),
            SeverityCount(name="Low", value=severity_counts["low"]),
            SeverityCount(name="Info", value=severity_counts["info"]),
        ],
        source_distribution=source_counts,
        event_trends=event_trends,
        active_endpoints=[
            EndpointSummaryOut(
                id=str(asset.id),
                hostname=asset.hostname,
                ip_address=str(asset.ip_address),
                os_family=asset.os_family,
                asset_type=asset.asset_type,
                criticality=asset.criticality,
                status=asset.status,
            )
            for asset in assets[:8]
        ],
        recent_security_activity=[to_normalized_event_out(row) for row in recent_rows],
    )
