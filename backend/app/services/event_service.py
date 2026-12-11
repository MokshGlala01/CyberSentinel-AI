"""SIEM log import, normalization, deduplication, export, and synthetic seeding."""

import csv
import io
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import List, Literal, Tuple
from uuid import UUID

from fastapi import HTTPException, UploadFile, status
from sqlalchemy.orm import Session

from app.adapters.base import NormalizedEventData, compute_dedup_hash
from app.adapters.registry import LogFormatType, parse_logs_by_format
from app.core.config import Settings
from app.models.soc import SecurityEvent
from app.repositories.event_repository import DatasetMode, SecurityEventRepository
from app.schemas.events import (
    EventIngestResponse,
    NormalizedSecurityEventOut,
    SecurityEventDetailOut,
    SyntheticSeedResponse,
)

ALLOWED_UPLOAD_EXTENSIONS = {".json", ".ndjson", ".csv", ".log", ".txt", ".xml"}

# RFC 5737 reserved documentation CIDR prefixes ONLY
_DOC_SOURCE_NETS = ("192.0.2.", "198.51.100.", "203.0.113.")
_DOC_DEST_NET = "198.51.100."

_SYNTHETIC_TEMPLATES = [
    (
        "wazuh",
        "TCP",
        "host_intrusion",
        "high",
        "5712",
        "SSH PAM brute-force authentication attempt",
        "Credential Access",
        "T1110.001",
    ),
    (
        "snort",
        "TCP",
        "network_intrusion",
        "critical",
        "1:2019401:5",
        "ET EXPLOIT SQL Injection UNION SELECT probe",
        "Initial Access",
        "T1190",
    ),
    (
        "linux_auth",
        "SSH",
        "authentication_failure",
        "medium",
        "LNX-AUTH-FAIL",
        "Failed password for invalid user admin",
        "Credential Access",
        "T1110",
    ),
    (
        "windows_event",
        "HOST",
        "Security",
        "critical",
        "WinEvent-4688",
        "Encoded PowerShell child process execution",
        "Execution",
        "T1059.001",
    ),
    (
        "ml_engine",
        "TLS",
        "anomaly_detection",
        "high",
        "ML-IFOREST-01",
        "IsolationForest flagged outbound byte volume spike",
        "Exfiltration",
        "T1041",
    ),
    (
        "nmap",
        "TCP",
        "network_discovery",
        "low",
        "NMAP-SYN-SCAN",
        "SYN port sweep detected across DMZ subnet",
        "Discovery",
        "T1046",
    ),
    (
        "owasp_zap",
        "HTTPS",
        "web_dast",
        "medium",
        "ZAP-10038",
        "Missing Content-Security-Policy header on portal endpoint",
        "Initial Access",
        "T1189",
    ),
    (
        "wazuh",
        "HOST",
        "file_integrity",
        "info",
        "550",
        "Integrity checksum verified on /etc/sshd_config",
        "Persistence",
        "T1543",
    ),
]


def to_normalized_event_out(row: SecurityEvent) -> NormalizedSecurityEventOut:
    """Map ORM SecurityEvent to canonical normalized output schema."""
    return NormalizedSecurityEventOut(
        id=row.id,
        timestamp=row.occurred_at,
        organization_id=row.organization_id,
        source=row.source,
        hostname=row.hostname,
        source_ip=str(row.source_ip) if row.source_ip else None,
        destination_ip=str(row.destination_ip) if row.destination_ip else None,
        protocol=row.protocol,
        event_category=row.event_category or row.event_type,
        severity=row.severity,
        rule_id=row.rule_id,
        description=row.description or row.event_type,
        raw_event_ref=row.raw_event_ref,
        ingest_source_type=row.ingest_source_type,  # type: ignore[arg-type]
        is_synthetic=row.is_synthetic,
    )


def to_event_detail_out(row: SecurityEvent) -> SecurityEventDetailOut:
    """Map ORM SecurityEvent to detailed view including raw payload."""
    base = to_normalized_event_out(row)
    return SecurityEventDetailOut(
        **base.model_dump(),
        mitre_tactic=row.mitre_tactic,
        mitre_technique=row.mitre_technique,
        dedup_hash=row.dedup_hash,
        ingested_at=row.ingested_at,
        raw_payload=row.raw_payload,
    )


def detect_upload_format(filename: str, content: str, explicit_format: str | None) -> LogFormatType:
    """Infer or validate the log format from filename extension and content."""
    valid_formats: set[str] = {"json", "csv", "windows_event", "linux_auth", "wazuh", "snort"}
    if explicit_format and explicit_format in valid_formats:
        return explicit_format  # type: ignore[return-value]

    ext = Path(filename).suffix.lower()
    if ext == ".csv":
        return "csv"
    if ext == ".xml":
        return "windows_event"

    stripped = content.lstrip()
    if stripped.startswith("<"):
        return "windows_event"
    if stripped.startswith("{") or stripped.startswith("["):
        if '"rule"' in stripped and '"agent"' in stripped:
            return "wazuh"
        if '"EventID"' in stripped and '"Channel"' in stripped:
            return "windows_event"
        if '"sid"' in stripped and '"src_addr"' in stripped:
            return "snort"
        return "json"

    if "[**]" in content and "->" in content:
        return "snort"
    return "linux_auth"


async def validate_and_decode_upload(
    upload: UploadFile, settings: Settings
) -> Tuple[str, str]:
    """Validate uploaded log filename, size, and UTF-8 content."""
    filename = Path(upload.filename or "logs.txt").name
    ext = Path(filename).suffix.lower()
    if ext not in ALLOWED_UPLOAD_EXTENSIONS:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=(
                f"Unsupported file extension '{ext}'. Allowed: "
                f"{', '.join(sorted(ALLOWED_UPLOAD_EXTENSIONS))}."
            ),
        )

    raw_bytes = await upload.read(settings.MAX_INGEST_FILE_BYTES + 1)
    if not raw_bytes:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Uploaded log file is empty.",
        )
    if len(raw_bytes) > settings.MAX_INGEST_FILE_BYTES:
        raise HTTPException(
            status_code=status.HTTP_413_CONTENT_TOO_LARGE,
            detail=(
                f"Uploaded file exceeds maximum limit of "
                f"{settings.MAX_INGEST_FILE_BYTES} bytes."
            ),
        )

    try:
        decoded = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Log file must be valid UTF-8 text.",
        ) from exc

    return filename, decoded


def ingest_normalized_events(
    db: Session,
    *,
    organization_id: UUID,
    fmt: str,
    normalized_events: List[NormalizedEventData],
    ingest_source_type: Literal["live", "imported", "synthetic"],
) -> EventIngestResponse:
    """Deduplicate and store normalized SIEM events for an organization."""
    repo = SecurityEventRepository(db)
    is_synthetic = ingest_source_type == "synthetic"

    candidate_pairs: List[Tuple[str, NormalizedEventData]] = []
    seen_in_batch: set[str] = set()
    batch_duplicates = 0

    for evt in normalized_events:
        dedup_hash = compute_dedup_hash(organization_id, evt, ingest_source_type)
        if dedup_hash in seen_in_batch:
            batch_duplicates += 1
            continue
        seen_in_batch.add(dedup_hash)
        candidate_pairs.append((dedup_hash, evt))

    existing_hashes = repo.find_existing_dedup_hashes(
        organization_id, [pair[0] for pair in candidate_pairs]
    )

    to_insert: List[SecurityEvent] = []
    db_duplicates = 0
    for dedup_hash, evt in candidate_pairs:
        if dedup_hash in existing_hashes:
            db_duplicates += 1
            continue
        to_insert.append(
            SecurityEvent(
                organization_id=organization_id,
                source=evt.source,
                event_type=evt.event_type,
                severity=evt.severity,
                source_ip=evt.source_ip,
                destination_ip=evt.destination_ip,
                mitre_tactic=evt.mitre_tactic,
                mitre_technique=evt.mitre_technique,
                hostname=evt.hostname,
                protocol=evt.protocol,
                event_category=evt.event_category,
                rule_id=evt.rule_id,
                description=evt.description,
                raw_event_ref=evt.raw_event_ref,
                dedup_hash=dedup_hash,
                ingest_source_type=ingest_source_type,
                is_synthetic=is_synthetic,
                raw_payload=evt.raw_payload,
                occurred_at=evt.occurred_at,
            )
        )

    repo.bulk_insert(to_insert)

    if to_insert:
        from app.services.correlation_service import run_correlation_engine

        run_correlation_engine(
            db,
            organization_id=organization_id,
            dataset_mode=ingest_source_type,
            record_audit=False,
        )

    return EventIngestResponse(
        format=fmt,
        ingest_source_type=ingest_source_type,
        received_count=len(normalized_events),
        inserted_count=len(to_insert),
        duplicate_count=batch_duplicates + db_duplicates,
        event_ids=[row.id for row in to_insert],
    )


def ingest_raw_log_text(
    db: Session,
    *,
    organization_id: UUID,
    fmt: LogFormatType,
    raw_content: str,
    ingest_source_type: Literal["live", "imported", "synthetic"],
    max_records: int,
) -> EventIngestResponse:
    """Parse raw text with the matching adapter, then deduplicate and store."""
    normalized = parse_logs_by_format(fmt, raw_content, max_records=max_records)
    return ingest_normalized_events(
        db,
        organization_id=organization_id,
        fmt=fmt,
        normalized_events=normalized,
        ingest_source_type=ingest_source_type,
    )


def generate_synthetic_dataset(
    db: Session,
    *,
    organization_id: UUID,
    count: int = 220,
) -> SyntheticSeedResponse:
    """Generate an isolated synthetic SIEM dataset using RFC 5737 reserved IPs."""
    anchor = datetime(2026, 12, 10, 18, 0, 0, tzinfo=timezone.utc)
    hosts = [
        "demo-auth-01",
        "demo-edge-fw-02",
        "demo-db-replica-03",
        "demo-win-ws-019",
        "demo-portal-staging",
        "demo-k8s-node-04",
    ]

    synthetic_events: List[NormalizedEventData] = []
    for idx in range(count):
        tpl = _SYNTHETIC_TEMPLATES[idx % len(_SYNTHETIC_TEMPLATES)]
        source, protocol, category, severity, rule_id, desc, tactic, tech = tpl

        src_net = _DOC_SOURCE_NETS[idx % len(_DOC_SOURCE_NETS)]
        src_host_octet = 10 + (idx % 200)
        dst_host_octet = 10 + ((idx * 3) % 40)

        src_ip = f"{src_net}{src_host_octet}"
        dst_ip = f"{_DOC_DEST_NET}{dst_host_octet}"
        hostname = hosts[idx % len(hosts)]
        occurred_at = anchor - timedelta(minutes=idx * 6)

        synthetic_events.append(
            NormalizedEventData(
                source=source,
                hostname=hostname,
                source_ip=src_ip,
                destination_ip=dst_ip,
                protocol=protocol,
                event_category=category,
                event_type=desc,
                severity=severity,  # type: ignore[arg-type]
                rule_id=rule_id,
                description=f"[SYNTHETIC DEMO #{idx + 1:03d}] {desc} on {hostname}",
                raw_event_ref=f"synthetic-demo-{idx + 1:04d}",
                occurred_at=occurred_at,
                mitre_tactic=tactic,
                mitre_technique=tech,
                raw_payload={
                    "synthetic": True,
                    "rfc5737_reserved": True,
                    "sequence": idx + 1,
                    "source_ip": src_ip,
                    "destination_ip": dst_ip,
                    "hostname": hostname,
                    "rule_id": rule_id,
                },
            )
        )

    ingest_res = ingest_normalized_events(
        db,
        organization_id=organization_id,
        fmt="synthetic",
        normalized_events=synthetic_events,
        ingest_source_type="synthetic",
    )

    return SyntheticSeedResponse(
        generated_count=count,
        inserted_count=ingest_res.inserted_count,
        duplicate_count=ingest_res.duplicate_count,
        reserved_ip_ranges=["192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24"],
    )


def _safe_csv_cell(value: object) -> str:
    """Neutralize spreadsheet formula injection in exported CSV cells."""
    text = "" if value is None else str(value)
    if text and text[0] in ("=", "+", "-", "@", "\t", "\r"):
        return f"'{text}"
    return text


def export_events_csv(
    db: Session,
    *,
    organization_id: UUID,
    dataset_mode: DatasetMode,
    q: str | None = None,
    severity: str | None = None,
    source: str | None = None,
    start_date: datetime | None = None,
    end_date: datetime | None = None,
) -> str:
    """Serialize filtered organization-scoped SIEM events into formula-safe CSV."""
    repo = SecurityEventRepository(db)
    rows = repo.list_for_export(
        organization_id=organization_id,
        dataset_mode=dataset_mode,
        q=q,
        severity=severity,
        source=source,
        start_date=start_date,
        end_date=end_date,
    )

    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(
        [
            "event_id",
            "timestamp_utc",
            "organization_id",
            "ingest_source_type",
            "is_synthetic",
            "source",
            "hostname",
            "source_ip",
            "destination_ip",
            "protocol",
            "event_category",
            "severity",
            "rule_id",
            "description",
            "raw_event_ref",
        ]
    )
    for row in rows:
        writer.writerow(
            [
                _safe_csv_cell(row.id),
                _safe_csv_cell(row.occurred_at.isoformat()),
                _safe_csv_cell(row.organization_id),
                _safe_csv_cell(row.ingest_source_type),
                _safe_csv_cell(row.is_synthetic),
                _safe_csv_cell(row.source),
                _safe_csv_cell(row.hostname or ""),
                _safe_csv_cell(row.source_ip or ""),
                _safe_csv_cell(row.destination_ip or ""),
                _safe_csv_cell(row.protocol or ""),
                _safe_csv_cell(row.event_category or row.event_type),
                _safe_csv_cell(row.severity),
                _safe_csv_cell(row.rule_id or ""),
                _safe_csv_cell(row.description or row.event_type),
                _safe_csv_cell(row.raw_event_ref or ""),
            ]
        )

    return output.getvalue()
