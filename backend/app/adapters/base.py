"""Base normalization contract, IP/timestamp validation, and deduplication hashing."""

import hashlib
import ipaddress
import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, Literal
from uuid import UUID

SeverityLiteral = Literal["info", "low", "medium", "high", "critical"]

ALLOWED_SOURCES = {
    "wazuh",
    "snort",
    "ml_engine",
    "owasp_zap",
    "nmap",
    "syslog",
    "windows_event",
    "linux_auth",
    "json_import",
    "csv_import",
    "synthetic",
}


@dataclass(frozen=True)
class NormalizedEventData:
    """Canonical SIEM normalized event record before persistence."""

    source: str
    hostname: str | None
    source_ip: str | None
    destination_ip: str | None
    protocol: str | None
    event_category: str
    event_type: str
    severity: SeverityLiteral
    rule_id: str | None
    description: str
    raw_event_ref: str
    occurred_at: datetime
    mitre_tactic: str | None = None
    mitre_technique: str | None = None
    raw_payload: Dict[str, Any] = field(default_factory=dict)


def normalize_ip(value: Any) -> str | None:
    """Validate and canonicalize an IPv4/IPv6 address or return None."""
    if value is None:
        return None
    text = str(value).strip()
    if not text or text.lower() in {"-", "n/a", "none", "null"}:
        return None
    try:
        return str(ipaddress.ip_address(text))
    except ValueError:
        return None


def normalize_timestamp(value: Any) -> datetime:
    """Parse ISO-8601 or common log timestamps into UTC datetime."""
    if isinstance(value, datetime):
        return (
            value.replace(tzinfo=timezone.utc)
            if value.tzinfo is None
            else value.astimezone(timezone.utc)
        )
    if value is None:
        return datetime.now(timezone.utc)

    raw = str(value).strip()
    if not raw:
        return datetime.now(timezone.utc)

    # Support Z suffix and common syslog / Windows ISO variants
    candidate = raw.replace("Z", "+00:00")
    try:
        parsed = datetime.fromisoformat(candidate)
        return (
            parsed.replace(tzinfo=timezone.utc)
            if parsed.tzinfo is None
            else parsed.astimezone(timezone.utc)
        )
    except ValueError:
        pass

    for fmt in ("%Y-%m-%d %H:%M:%S", "%m/%d/%Y %H:%M:%S"):
        try:
            parsed = datetime.strptime(raw, fmt)
            return parsed.replace(tzinfo=timezone.utc)
        except ValueError:
            continue

    try:
        current_year = datetime.now(timezone.utc).year
        parsed = datetime.strptime(f"{current_year} {raw}", "%Y %b %d %H:%M:%S")
        return parsed.replace(tzinfo=timezone.utc)
    except ValueError:
        pass

    return datetime.now(timezone.utc)


def normalize_severity(value: Any) -> SeverityLiteral:
    """Map string or numeric severity scales into canonical SIEM severities."""
    if value is None:
        return "info"
    text = str(value).strip().lower()
    if text in {"critical", "crit", "emergency", "alert", "1"}:
        return "critical"
    if text in {"high", "error", "err", "2"}:
        return "high"
    if text in {"medium", "med", "warning", "warn", "3"}:
        return "medium"
    if text in {"low", "notice", "4"}:
        return "low"
    if text in {"info", "informational", "debug", "0", "5"}:
        return "info"

    try:
        num = int(float(text))
        if num >= 12:
            return "critical"
        if num >= 8:
            return "high"
        if num >= 5:
            return "medium"
        if num >= 3:
            return "low"
        return "info"
    except ValueError:
        return "medium"


def sanitize_source(value: Any, default: str = "json_import") -> str:
    """Ensure source conforms to the database source check constraint."""
    if value is None:
        return default
    cleaned = str(value).strip().lower().replace(" ", "_").replace("-", "_")
    aliases = {
        "windows": "windows_event",
        "win_event": "windows_event",
        "winevent": "windows_event",
        "auth": "linux_auth",
        "auth_log": "linux_auth",
        "sshd": "linux_auth",
        "snort_ids": "snort",
        "wazuh_siem": "wazuh",
    }
    mapped = aliases.get(cleaned, cleaned)
    return mapped if mapped in ALLOWED_SOURCES else default


def compute_dedup_hash(
    organization_id: UUID,
    event: NormalizedEventData,
    ingest_source_type: str,
) -> str:
    """Compute a deterministic SHA-256 fingerprint for deduplication per organization."""
    fingerprint = {
        "organization_id": str(organization_id),
        "ingest_source_type": ingest_source_type,
        "source": event.source,
        "occurred_at": event.occurred_at.isoformat(),
        "hostname": event.hostname or "",
        "source_ip": event.source_ip or "",
        "destination_ip": event.destination_ip or "",
        "protocol": (event.protocol or "").upper(),
        "rule_id": event.rule_id or "",
        "event_category": event.event_category,
        "description": event.description,
    }
    encoded = json.dumps(fingerprint, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()
