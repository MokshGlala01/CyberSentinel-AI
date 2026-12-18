"""Pydantic schemas for Phase 9 Cyber Threat Intelligence and Vulnerability Assessment."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Dict, List, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field

IndicatorType = Literal["ipv4", "ipv6", "domain", "sha256", "cve"]
CtiProvider = Literal["virustotal", "abuseipdb", "nvd", "mitre_attack"]
VulnStatus = Literal["open", "patching", "mitigated", "accepted_risk"]
SeverityType = Literal["info", "low", "medium", "high", "critical"]


class CtiLookupRequest(BaseModel):
    """Reputation / CVE intelligence query validated server-side."""

    model_config = ConfigDict(extra="forbid")

    indicator_value: str = Field(..., min_length=2, max_length=512)
    indicator_type: IndicatorType
    providers: List[CtiProvider] | None = None
    force_refresh: bool = False
    save_as_ioc: bool = False
    category: str = Field(default="malicious_host", max_length=64)


class CtiProviderResultOut(BaseModel):
    """Single provider lookup result with caching, rate-limit, and attribution."""

    id: UUID | None = None
    provider: CtiProvider
    indicator_value: str
    indicator_type: IndicatorType
    status: Literal["hit", "clean", "not_found", "rate_limited", "unconfigured", "error"]
    risk_score: float | None = None
    severity: str | None = None
    source_attribution: str
    mitre_tactic: str | None = None
    mitre_technique: str | None = None
    summary: str
    from_cache: bool = False
    cached_until: datetime | None = None
    last_updated_at: datetime
    raw_summary: Dict[str, Any] = Field(default_factory=dict)


class CtiLookupResponse(BaseModel):
    """Aggregated CTI lookup response across selected providers."""

    indicator_value: str
    indicator_type: IndicatorType
    results: List[CtiProviderResultOut]
    saved_ioc_id: UUID | None = None


class ThreatIndicatorCreateRequest(BaseModel):
    """Manual or Analyst-curated IOC registration."""

    model_config = ConfigDict(extra="forbid")

    indicator_value: str = Field(..., min_length=2, max_length=512)
    indicator_type: Literal["ipv4", "ipv6", "domain", "url", "sha256", "md5"]
    category: str = Field(default="malicious_host", max_length=64)
    confidence: int = Field(default=75, ge=0, le=100)
    threat_actor: str | None = Field(default=None, max_length=255)
    source: str = Field(default="soc_manual", max_length=120)
    mitre_tactic: str | None = Field(default=None, max_length=120)
    mitre_technique: str | None = Field(default=None, max_length=64)
    summary: str | None = Field(default=None, max_length=1000)


class ThreatIndicatorUpdateRequest(BaseModel):
    """Update IOC status, confidence, categorization, or MITRE mapping."""

    model_config = ConfigDict(extra="forbid")

    category: str | None = Field(default=None, max_length=64)
    confidence: int | None = Field(default=None, ge=0, le=100)
    threat_actor: str | None = Field(default=None, max_length=255)
    mitre_tactic: str | None = Field(default=None, max_length=120)
    mitre_technique: str | None = Field(default=None, max_length=64)
    is_active: bool | None = None


class ThreatIndicatorOut(BaseModel):
    """Serialized IOC record."""

    id: UUID
    organization_id: UUID
    indicator_value: str
    indicator_type: str
    category: str
    confidence: int
    threat_actor: str | None = None
    source: str
    mitre_tactic: str | None = None
    mitre_technique: str | None = None
    summary: str | None = None
    enrichment_data: Dict[str, Any] = Field(default_factory=dict)
    is_active: bool
    is_synthetic: bool
    last_checked_at: datetime | None = None
    first_seen_at: datetime
    last_seen_at: datetime


class MitreTechniqueOut(BaseModel):
    """ATT&CK technique coverage entry with live alert/IOC linkage counts."""

    technique_id: str
    name: str
    tactic: str
    severity: SeverityType
    description: str
    mitigations: str
    observed_events_count: int = 0
    linked_iocs_count: int = 0


class AssetAuthorizeRequest(BaseModel):
    """Administrator confirmation of asset ownership and explicit assessment permission."""

    model_config = ConfigDict(extra="forbid")

    ownership_confirmed: bool
    authorization_confirmed: bool
    target_url: str | None = Field(default=None, max_length=512)
    authorization_notes: str | None = Field(default=None, max_length=1000)


class ScanRequestCreate(BaseModel):
    """Request an authorized assessment scan (requires approval before execution)."""

    model_config = ConfigDict(extra="forbid")

    asset_id: UUID
    tool: Literal["nmap", "owasp_zap", "header_inspect", "tls_inspect"]
    profile: str = Field(default="safe_lab_check", max_length=120)


class ScanApprovalRequest(BaseModel):
    """Administrator scan approval or rejection payload."""

    model_config = ConfigDict(extra="forbid")

    decision: Literal["approved", "rejected"]
    approval_notes: str | None = Field(default=None, max_length=1000)


class ScanReportImportRequest(BaseModel):
    """Import offline/lab Nmap XML or OWASP ZAP JSON/XML scan report cleanly."""

    model_config = ConfigDict(extra="forbid")

    asset_id: UUID | None = None
    raw_content: str = Field(..., min_length=10, max_length=4_000_000)
    target_label: str | None = Field(default=None, max_length=255)


class ScanJobOut(BaseModel):
    """Serialized scan job / report import entry."""

    id: UUID
    organization_id: UUID
    asset_id: UUID | None = None
    hostname: str | None = None
    tool: str
    target: str
    profile: str
    status: str
    authorization_status: str
    findings_count: int
    findings_summary: Dict[str, Any] = Field(default_factory=dict)
    approval_notes: str | None = None
    is_synthetic: bool = False
    started_at: datetime | None = None
    completed_at: datetime | None = None
    created_at: datetime


class VulnerabilityFindingDetailOut(BaseModel):
    """Extended Phase 9 vulnerability finding with classification, port & remediation."""

    id: UUID
    organization_id: UUID
    asset_id: UUID | None = None
    scan_job_id: UUID | None = None
    hostname: str | None = None
    cve_id: str
    title: str | None = None
    description: str | None = None
    remediation: str | None = None
    port: int | None = None
    service_name: str | None = None
    package_name: str | None = None
    cvss_score: float | None = None
    severity: str
    status: str
    discovered_by: str
    is_synthetic: bool = False
    discovered_at: datetime
    updated_at: datetime


class VulnerabilityUpdateRequest(BaseModel):
    """Track remediation lifecycle on a finding."""

    model_config = ConfigDict(extra="forbid")

    status: VulnStatus
    remediation: str | None = Field(default=None, max_length=2000)


class VulnerabilityReportPdfOut(BaseModel):
    """Generated PDF vulnerability report metadata and signed URL."""

    report_id: UUID
    title: str
    storage_path: str
    findings_included: int
    signed_url: str | None = None
    created_at: datetime
