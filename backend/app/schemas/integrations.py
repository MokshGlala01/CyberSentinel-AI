"""Pydantic schemas for Wazuh SIEM, Snort IDS, and Network Monitoring APIs."""

from datetime import datetime
from typing import Any, Dict, List, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field

from app.adapters.base import SeverityLiteral


class IntegrationSyncLogOut(BaseModel):
    """Serializable synchronization run history entry."""

    model_config = ConfigDict(from_attributes=True)

    id: UUID
    provider: str
    sync_mode: str
    status: str
    events_received: int
    events_inserted: int
    duplicates_skipped: int
    agents_synced: int
    vulnerabilities_synced: int
    cursor_timestamp: datetime | None = None
    error_message: str | None = None
    details: Dict[str, Any] = Field(default_factory=dict)
    created_at: datetime


class IntegrationConnectorStatus(BaseModel):
    """Sanitized server-side status and telemetry summary for an integration connector."""

    provider: str
    display_name: str
    is_enabled: bool
    endpoint_url: str | None = None
    secondary_url: str | None = None
    connection_status: Literal["healthy", "configured", "not_configured", "error"]
    tls_mode: Literal["custom_ca", "system_ca", "not_applicable"]
    tls_ca_configured: bool
    credentials_configured: bool
    polling_interval_seconds: int = 60
    last_sync_at: datetime | None = None
    last_cursor_ts: datetime | None = None
    last_sync_mode: str | None = None
    last_error: str | None = None
    stats: Dict[str, int] = Field(default_factory=dict)
    severity_mapping: Dict[str, str] = Field(default_factory=dict)
    config: Dict[str, Any] = Field(default_factory=dict)
    recent_logs: List[IntegrationSyncLogOut] = Field(default_factory=list)


class IntegrationConnectorConfigUpdate(BaseModel):
    """Admin-managed connector configuration (never accepts raw passwords in DB config)."""

    is_enabled: bool = True
    endpoint_url: str | None = Field(default=None, max_length=512)
    polling_interval_seconds: int = Field(default=60, ge=10, le=86400)
    severity_mapping: Dict[str, SeverityLiteral] | None = None
    extra_config: Dict[str, Any] = Field(default_factory=dict)


class WazuhSyncRequest(BaseModel):
    """Parameters for incremental live Wazuh SIEM synchronization."""

    max_events: int = Field(default=100, ge=1, le=500)
    sync_agents: bool = True
    sync_vulnerabilities: bool = True
    since_timestamp: datetime | None = None


class WazuhSyncResponse(BaseModel):
    """Result summary for Wazuh health check, live sync, or offline sample fallback."""

    provider: str = "wazuh"
    status: Literal["success", "partial", "error"]
    sync_mode: Literal["health_check", "live_api", "sample_fallback"]
    indexer_status: str
    server_api_status: str
    tls_mode: str
    events_received: int = 0
    events_inserted: int = 0
    duplicates_skipped: int = 0
    agents_synced: int = 0
    vulnerabilities_synced: int = 0
    alerts_created: int = 0
    incidents_created: int = 0
    cursor_timestamp: datetime | None = None
    message: str
    error_message: str | None = None


class SnortIngestRequest(BaseModel):
    """Structured or fast-alert Snort IDS ingestion payload."""

    raw_content: str = Field(..., min_length=1, max_length=2_000_000)
    log_format: Literal["auto", "json", "fast"] = "auto"
    ingest_source_type: Literal["live", "imported"] = "live"


class SnortSyncResponse(BaseModel):
    """Result summary for Snort IDS ingestion or sample fallback import."""

    provider: str = "snort"
    status: Literal["success", "error"]
    sync_mode: Literal["manual_ingest", "sample_fallback"]
    events_received: int = 0
    events_inserted: int = 0
    duplicates_skipped: int = 0
    alerts_created: int = 0
    incidents_created: int = 0
    applied_severity_map: Dict[str, str] = Field(default_factory=dict)
    message: str
    error_message: str | None = None


class VulnerabilityFindingOut(BaseModel):
    """Vulnerability finding discovered across monitored assets."""

    model_config = ConfigDict(from_attributes=True)

    id: UUID
    asset_id: UUID | None = None
    hostname: str | None = None
    cve_id: str
    package_name: str | None = None
    cvss_score: float | None = None
    severity: str
    status: str
    discovered_by: str
    discovered_at: datetime


class NetworkAssetItem(BaseModel):
    """Registered asset for Network Monitoring view."""

    id: UUID
    hostname: str
    ip_address: str
    os_family: str | None = None
    asset_type: str
    criticality: str
    status: str
    agent_count: int = 0


class NetworkAgentItem(BaseModel):
    """Sensor or host agent health entry."""

    id: UUID
    asset_id: UUID | None = None
    agent_name: str
    agent_type: str
    external_agent_id: str
    version: str | None = None
    status: str
    last_heartbeat_at: datetime | None = None
    os_name: str | None = None
    ip_address: str | None = None


class ProtocolMetric(BaseModel):
    """Protocol count aggregated from observed security events."""

    protocol: str
    count: int


class NetworkTrendPoint(BaseModel):
    """Time bucket trend for observed network and IDS events."""

    bucket: str
    total: int
    high_critical: int


class NetworkTopologyNode(BaseModel):
    """Asset or IP node derived strictly from registered assets and observed events."""

    id: str
    label: str
    node_type: Literal["asset", "sensor", "external_ip", "internal_ip"]
    ip_address: str | None = None
    status: str = "unknown"
    criticality: str | None = None
    event_count: int = 0


class NetworkTopologyEdge(BaseModel):
    """Observed connection or sensor-to-asset relationship (never fabricated)."""

    source: str
    target: str
    relation: Literal["monitors", "observed_traffic"]
    protocol: str | None = None
    event_count: int = 1
    max_severity: str = "info"


class ObservedNetworkEvent(BaseModel):
    """Network-relevant security event observed by Snort, Wazuh, or SIEM."""

    id: UUID
    source: str
    hostname: str | None = None
    source_ip: str | None = None
    destination_ip: str | None = None
    protocol: str | None = None
    event_category: str | None = None
    severity: str
    rule_id: str | None = None
    description: str | None = None
    ingest_source_type: str
    occurred_at: datetime


class NetworkOverviewResponse(BaseModel):
    """Database-derived network monitoring, sensor health, and observed topology payload."""

    dataset_mode: Literal["live", "demo"]
    has_live_sensor_telemetry: bool
    has_imported_sample_telemetry: bool
    monitoring_notice: str
    summary: Dict[str, Any] = Field(default_factory=dict)
    assets: List[NetworkAssetItem] = Field(default_factory=list)
    agents: List[NetworkAgentItem] = Field(default_factory=list)
    sensor_health: List[Dict[str, Any]] = Field(default_factory=list)
    protocol_distribution: List[ProtocolMetric] = Field(default_factory=list)
    event_trends: List[NetworkTrendPoint] = Field(default_factory=list)
    observed_events: List[ObservedNetworkEvent] = Field(default_factory=list)
    topology_nodes: List[NetworkTopologyNode] = Field(default_factory=list)
    topology_edges: List[NetworkTopologyEdge] = Field(default_factory=list)
