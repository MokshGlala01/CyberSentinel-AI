"""Pydantic schemas for database-derived SIEM dashboard analytics."""

from typing import Dict, List, Literal

from pydantic import BaseModel

from app.schemas.events import NormalizedSecurityEventOut


class SeverityCount(BaseModel):
    """Count of events per severity level."""

    name: str
    value: int


class EventTrendPoint(BaseModel):
    """Time-bucketed event activity counts."""

    bucket: str
    total: int
    critical_or_high: int


class EndpointSummaryOut(BaseModel):
    """Endpoint/asset health summary derived from organization assets."""

    id: str
    hostname: str
    ip_address: str
    os_family: str | None
    asset_type: str
    criticality: str
    status: str


class DashboardMetricsResponse(BaseModel):
    """API-driven, database-derived SOC dashboard analytics."""

    organization_id: str
    dataset_mode: Literal["live", "imported", "synthetic"]
    is_realtime_monitoring: bool
    monitoring_notice: str
    total_events: int
    critical_alerts: int
    active_incidents: int
    resolved_incidents: int
    monitored_endpoints: int
    security_posture_score: int
    severity_distribution: List[SeverityCount]
    source_distribution: Dict[str, int]
    event_trends: List[EventTrendPoint]
    active_endpoints: List[EndpointSummaryOut]
    recent_security_activity: List[NormalizedSecurityEventOut]
