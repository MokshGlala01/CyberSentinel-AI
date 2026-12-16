"""Snort NIDS JSON and fast-alert log adapter with configurable severity mapping."""

import json
import re
from typing import Any, Dict, List

from app.adapters.base import (
    NormalizedEventData,
    SeverityLiteral,
    normalize_ip,
    normalize_severity,
    normalize_timestamp,
)

DEFAULT_SNORT_PRIORITY_MAP: Dict[str, SeverityLiteral] = {
    "1": "critical",
    "2": "high",
    "3": "medium",
    "4": "low",
}

_SNORT_FAST_RE = re.compile(
    r"(?:(?P<ts>\d{2}/\d{2}-\d{2}:\d{2}:\d{2}\.\d+|\S+T\S+)\s+)?"
    r"\[\*\*\]\s*\[(?P<rule_id>[\d:]+)\]\s*(?P<msg>.+?)\s*\[\*\*\]\s*"
    r"(?:\[Classification:\s*(?P<class>[^\]]+)\]\s*)?"
    r"(?:\[Priority:\s*(?P<prio>\d+)\]\s*)?"
    r"\{(?P<proto>[A-Za-z0-9_-]+)\}\s*"
    r"(?P<src>[\d.:a-fA-F]+?)(?::\d+)?\s*->\s*(?P<dst>[\d.:a-fA-F]+?)(?::\d+)?$"
)


def _map_snort_severity(
    raw_value: Any, severity_map: Dict[str, SeverityLiteral] | None
) -> SeverityLiteral:
    """Resolve Snort priority or severity using custom mapping when configured."""
    if raw_value is not None and severity_map:
        key = str(raw_value).strip().lower()
        if key in severity_map:
            return normalize_severity(severity_map[key])
    if raw_value is not None:
        default_key = str(raw_value).strip().lower()
        if default_key in DEFAULT_SNORT_PRIORITY_MAP:
            return DEFAULT_SNORT_PRIORITY_MAP[default_key]
    return normalize_severity(raw_value)


def parse_snort_logs(
    raw_content: str,
    severity_map: Dict[str, SeverityLiteral] | None = None,
) -> List[NormalizedEventData]:
    """Normalize Snort JSON alert lines or Snort fast-alert text lines."""
    stripped = raw_content.strip()
    if not stripped:
        return []

    if stripped.startswith("[") or stripped.startswith("{"):
        records: List[Dict[str, Any]] = []
        if stripped.startswith("["):
            parsed = json.loads(stripped)
            if isinstance(parsed, list):
                records = [r for r in parsed if isinstance(r, dict)]
        else:
            try:
                obj = json.loads(stripped)
                if isinstance(obj, dict):
                    if isinstance(obj.get("alerts"), list):
                        records = [r for r in obj["alerts"] if isinstance(r, dict)]
                    elif isinstance(obj.get("events"), list):
                        records = [r for r in obj["events"] if isinstance(r, dict)]
                    else:
                        records = [obj]
            except json.JSONDecodeError:
                for line in stripped.splitlines():
                    line = line.strip()
                    if line:
                        item = json.loads(line)
                        if isinstance(item, dict):
                            records.append(item)

        results: List[NormalizedEventData] = []
        for idx, rec in enumerate(records, start=1):
            prio = rec.get("priority") if rec.get("priority") is not None else rec.get("severity")
            msg = str(rec.get("msg") or rec.get("alert") or "Snort NIDS alert")
            gid = rec.get("gid", 1)
            sid = rec.get("sid") or rec.get("rule_id")
            rev = rec.get("rev", 1)
            if sid and ":" in str(sid):
                rule_id = str(sid)
            else:
                rule_id = f"{gid}:{sid}:{rev}" if sid else None

            results.append(
                NormalizedEventData(
                    source="snort",
                    hostname=str(rec.get("sensor") or rec.get("hostname") or "snort-sensor"),
                    source_ip=normalize_ip(rec.get("src_addr") or rec.get("src_ip")),
                    destination_ip=normalize_ip(rec.get("dst_addr") or rec.get("dst_ip")),
                    protocol=str(rec.get("proto") or rec.get("protocol") or "TCP").upper(),
                    event_category=str(rec.get("class") or "network_intrusion")
                    .strip()
                    .lower()
                    .replace(" ", "_"),
                    event_type=msg[:150],
                    severity=_map_snort_severity(prio, severity_map),
                    rule_id=rule_id,
                    description=msg,
                    raw_event_ref=str(rec.get("event_id") or f"snort-json-{idx}"),
                    occurred_at=normalize_timestamp(rec.get("timestamp")),
                    raw_payload=rec,
                )
            )
        return results

    # Parse Snort fast alert text format
    results = []
    for idx, raw_line in enumerate(stripped.splitlines(), start=1):
        line = raw_line.strip()
        if not line:
            continue
        match = _SNORT_FAST_RE.search(line)
        if match:
            prio = match.group("prio")
            severity = _map_snort_severity(prio, severity_map)
            msg = match.group("msg").strip()
            raw_cat = (match.group("class") or "network_intrusion").strip()
            results.append(
                NormalizedEventData(
                    source="snort",
                    hostname="snort-sensor",
                    source_ip=normalize_ip(match.group("src")),
                    destination_ip=normalize_ip(match.group("dst")),
                    protocol=match.group("proto").upper(),
                    event_category=raw_cat.lower().replace(" ", "_"),
                    event_type=msg[:150],
                    severity=severity,
                    rule_id=match.group("rule_id"),
                    description=msg,
                    raw_event_ref=f"snort-fast-{idx}",
                    occurred_at=normalize_timestamp(match.group("ts")),
                    raw_payload={"raw_line": line},
                )
            )
    return results
