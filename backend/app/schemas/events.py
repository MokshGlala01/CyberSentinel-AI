"""Pydantic schemas for SIEM normalized security events, ingestion, and export."""

from datetime import datetime
from typing import Any, Dict, List, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field

from app.adapters.registry import LogFormatType

DatasetModeType = Literal["live", "imported", "synthetic"]


class NormalizedSecurityEventOut(BaseModel):
    """Canonical SIEM normalized event record returned in list & dashboard views."""

    id: UUID = Field(..., description="Unique Event ID")
    timestamp: datetime = Field(..., description="UTC event occurrence timestamp")
    organization_id: UUID = Field(..., description="Owning Organization ID")
    source: str
    hostname: str | None = None
    source_ip: str | None = None
    destination_ip: str | None = None
    protocol: str | None = None
    event_category: str
    severity: str
    rule_id: str | None = None
    description: str
    raw_event_ref: str | None = None
    ingest_source_type: DatasetModeType
    is_synthetic: bool


class SecurityEventDetailOut(NormalizedSecurityEventOut):
    """Full SIEM event detail including MITRE attribution and raw payload."""

    mitre_tactic: str | None = None
    mitre_technique: str | None = None
    dedup_hash: str | None = None
    ingested_at: datetime
    raw_payload: Dict[str, Any]


class PaginatedEventsResponse(BaseModel):
    """Paginated, dataset-isolated SIEM events response."""

    items: List[NormalizedSecurityEventOut]
    total: int
    page: int
    page_size: int
    total_pages: int
    dataset_mode: DatasetModeType
    is_realtime_monitoring: bool
    notice: str


class EventIngestRequest(BaseModel):
    """Structured raw log ingestion payload for supported SIEM adapters."""

    model_config = ConfigDict(extra="forbid")

    format: LogFormatType
    content: str = Field(..., min_length=1, max_length=2_000_000)
    ingest_source_type: Literal["live", "imported", "synthetic"] = "imported"


class EventIngestResponse(BaseModel):
    """Summary returned after normalizing, deduplicating, and storing logs."""

    format: str
    ingest_source_type: Literal["live", "imported", "synthetic"]
    received_count: int
    inserted_count: int
    duplicate_count: int
    event_ids: List[UUID]


class SyntheticSeedRequest(BaseModel):
    """Request parameters for isolated RFC 5737 synthetic demo dataset seeding."""

    model_config = ConfigDict(extra="forbid")

    count: int = Field(default=220, ge=200, le=500)


class SyntheticSeedResponse(BaseModel):
    """Summary of generated isolated synthetic security events."""

    generated_count: int
    inserted_count: int
    duplicate_count: int
    dataset_mode: Literal["synthetic"] = "synthetic"
    is_realtime_monitoring: bool = False
    reserved_ip_ranges: List[str]
