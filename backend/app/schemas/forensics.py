"""Pydantic schemas for digital forensics cases, evidence integrity, custody, and PDF reports."""

from datetime import datetime
from typing import Any, Dict, List, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field

ForensicCaseStatusLiteral = Literal[
    "open",
    "in_analysis",
    "verified",
    "reported",
    "closed",
]

ForensicPriorityLiteral = Literal["low", "medium", "high", "critical"]

ArtifactTypeLiteral = Literal[
    "pcap",
    "memory_dump",
    "disk_image",
    "log_bundle",
    "zap_report",
    "document",
    "telemetry",
    "image",
    "other",
]

EvidenceCategoryLiteral = Literal[
    "network_capture",
    "volatile_memory",
    "disk_artifact",
    "log_archive",
    "security_report",
    "host_artifact",
    "document",
    "other",
]

CustodyActionLiteral = Literal[
    "collected",
    "uploaded",
    "verified",
    "transferred",
    "accessed",
    "archived",
]


class ForensicCaseCreateRequest(BaseModel):
    """Create a digital forensic case linked to an organization security incident."""

    model_config = ConfigDict(extra="forbid")

    incident_id: UUID
    case_number: str | None = Field(default=None, min_length=3, max_length=64)
    title: str = Field(..., min_length=3, max_length=255)
    summary: str | None = Field(default=None, max_length=4000)
    priority: ForensicPriorityLiteral = "high"
    lead_examiner_id: UUID | None = None
    findings: str | None = Field(default=None, max_length=8000)
    limitations: str | None = Field(default=None, max_length=4000)
    recommendations: str | None = Field(default=None, max_length=4000)


class ForensicCaseUpdateRequest(BaseModel):
    """Update forensic case status, findings, limitations, or recommendations."""

    model_config = ConfigDict(extra="forbid")

    status: ForensicCaseStatusLiteral | None = None
    priority: ForensicPriorityLiteral | None = None
    title: str | None = Field(default=None, min_length=3, max_length=255)
    summary: str | None = Field(default=None, max_length=4000)
    lead_examiner_id: UUID | None = None
    unassign: bool = False
    findings: str | None = Field(default=None, max_length=8000)
    limitations: str | None = Field(default=None, max_length=4000)
    recommendations: str | None = Field(default=None, max_length=4000)


class ForensicNoteCreateRequest(BaseModel):
    """Create a forensic investigation note associated with a case and its incident."""

    model_config = ConfigDict(extra="forbid")

    content: str = Field(..., min_length=1, max_length=4000)
    is_pinned: bool = False


class ForensicNoteOut(BaseModel):
    """Serialized forensic investigation note."""

    id: UUID
    incident_id: UUID
    forensic_case_id: UUID | None
    author_id: UUID | None
    author_name: str | None = None
    content: str
    is_pinned: bool
    created_at: datetime


class ReconstructedTimelineEventOut(BaseModel):
    """Unified chronological forensic timeline event."""

    timestamp: str
    source: str
    event_type: str
    description: str
    reference_id: str | None = None


class ChainOfCustodyEntryOut(BaseModel):
    """Append-only cryptographic chain-of-custody record."""

    id: UUID
    evidence_file_id: UUID
    actor_id: UUID | None
    actor_name: str | None = None
    action: str
    notes: str | None
    previous_hash: str
    current_hash: str
    recorded_at: datetime


class CustodyTransferRequest(BaseModel):
    """Append a custody action (transfer, review, archive) onto an evidence artifact."""

    model_config = ConfigDict(extra="forbid")

    action: CustodyActionLiteral = "transferred"
    notes: str = Field(..., min_length=2, max_length=2000)


class EvidenceAccessLogOut(BaseModel):
    """Immutable access/verification history entry for an evidence file."""

    id: UUID
    evidence_file_id: UUID
    actor_id: UUID | None
    actor_name: str | None = None
    access_type: str
    ip_address: str | None
    details: Dict[str, Any]
    accessed_at: datetime


class EvidenceFileOut(BaseModel):
    """Core evidence metadata shown in lists and case inventories."""

    id: UUID
    organization_id: UUID
    case_id: UUID | None
    incident_id: UUID
    original_filename: str
    storage_location: str
    artifact_type: str
    category: str
    mime_type: str | None
    file_size_bytes: int
    sha256_hash: str
    uploaded_by: UUID | None
    uploaded_by_name: str | None = None
    collection_timestamp: datetime
    integrity_status: str
    last_verified_at: datetime | None = None


class EvidenceDetailOut(EvidenceFileOut):
    """Full forensic evidence details including metadata, custody chain, and access history."""

    metadata: Dict[str, Any]
    custody_chain_valid: bool
    custody_chain_issues: List[str] = Field(default_factory=list)
    chain_of_custody: List[ChainOfCustodyEntryOut] = Field(default_factory=list)
    access_history: List[EvidenceAccessLogOut] = Field(default_factory=list)


class EvidenceVerificationResultOut(BaseModel):
    """Result returned after recomputing stored evidence SHA-256 & verifying custody chain."""

    evidence_id: UUID
    original_filename: str
    integrity_status: Literal["verified", "mismatch", "unavailable"]
    hash_matched: bool
    custody_chain_valid: bool
    expected_sha256: str
    recomputed_sha256: str | None
    custody_chain_issues: List[str] = Field(default_factory=list)
    verified_at: datetime
    message: str


class EvidenceSignedUrlOut(BaseModel):
    """Short-lived signed download URL response for private evidence."""

    evidence_id: UUID
    bucket: str
    scoped_path: str
    expires_in_seconds: int
    signed_url: str


class ReportRecordOut(BaseModel):
    """Serialized forensic report record."""

    id: UUID
    organization_id: UUID
    forensic_case_id: UUID | None
    incident_id: UUID | None
    title: str
    report_type: str
    storage_bucket: str
    storage_path: str
    generated_by: UUID | None
    generated_by_name: str | None = None
    status: str
    created_at: datetime
    download_endpoint: str
    academic_disclaimer: str


class ForensicCaseOut(BaseModel):
    """Summary serialized forensic investigation case."""

    id: UUID
    organization_id: UUID
    incident_id: UUID
    incident_case_number: str | None = None
    incident_title: str | None = None
    case_number: str
    title: str
    summary: str | None
    priority: str = "high"
    status: str
    lead_examiner_id: UUID | None
    lead_examiner_name: str | None = None
    evidence_count: int = 0
    verified_evidence_count: int = 0
    mismatch_evidence_count: int = 0
    created_at: datetime
    updated_at: datetime


class ForensicCaseDetailOut(ForensicCaseOut):
    """Complete forensic investigation case view."""

    findings: str | None = None
    limitations: str | None = None
    recommendations: str | None = None
    reconstructed_timeline: List[ReconstructedTimelineEventOut] = Field(
        default_factory=list
    )
    evidence_files: List[EvidenceFileOut] = Field(default_factory=list)
    notes: List[ForensicNoteOut] = Field(default_factory=list)
    reports: List[ReportRecordOut] = Field(default_factory=list)
