"""Snort NIDS JSON and fast-alert log adapter."""

import json
import re
from typing import Any, Dict, List

from app.adapters.base import (
    NormalizedEventData,
    normalize_ip,
    normalize_severity,
    normalize_timestamp,
)

_SNORT_FAST_RE = re.compile(
    r"(?:(?P<ts>\d{2}/\d{2}-\d{2}:\d{2}:\d{2}\.\d+|\S+T\S+)\s+)?"
    r"\[\*\*\]\s*\[(?P<rule_id>[\d:]+)\]\s*(?P<msg>.+?)\s*\[\*\*\]\s*"
    r"(?:\[Classification:\s*(?P<class>[^\]]+)\]\s*)?"
    r"(?:\[Priority:\s*(?P<prio>\d+)\]\s*)?"
    r"\{(?P<proto>[A-Za-z0-9_-]+)\}\s*"
    r"(?P<src>[\d.:a-fA-F]+?)(?::\d+)?\s*->\s*(?P<dst>[\d.:a-fA-F]+?)(?::\d+)?$"
)


def parse_snort_logs(raw_content: str) -> List[NormalizedEventData]:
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
            for line in stripped.splitlines():
                line = line.strip()
                if line:
                    item = json.loads(line)
                    if isinstance(item, dict):
                        records.append(item)

        results: List[NormalizedEventData] = []
        for idx, rec in enumerate(records, start=1):
            prio = rec.get("priority") or rec.get("severity")
            msg = str(rec.get("msg") or rec.get("alert") or "Snort NIDS alert")
            gid = rec.get("gid", 1)
            sid = rec.get("sid") or rec.get("rule_id")
            rev = rec.get("rev", 1)
            rule_id = f"{gid}:{sid}:{rev}" if sid else None

            results.append(
                NormalizedEventData(
                    source="snort",
                    hostname=str(rec.get("sensor") or rec.get("hostname") or "snort-sensor"),
                    source_ip=normalize_ip(rec.get("src_addr") or rec.get("src_ip")),
                    destination_ip=normalize_ip(rec.get("dst_addr") or rec.get("dst_ip")),
                    protocol=str(rec.get("proto") or rec.get("protocol") or "TCP").upper(),
                    event_category=str(rec.get("class") or "network_intrusion"),
                    event_type=msg[:150],
                    severity=normalize_severity(prio),
                    rule_id=rule_id,
                    description=msg,
                    raw_event_ref=f"snort-json-{idx}",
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
            severity = normalize_severity(prio)
            msg = match.group("msg").strip()
            results.append(
                NormalizedEventData(
                    source="snort",
                    hostname="snort-sensor",
                    source_ip=normalize_ip(match.group("src")),
                    destination_ip=normalize_ip(match.group("dst")),
                    protocol=match.group("proto").upper(),
                    event_category=(match.group("class") or "network_intrusion").strip(),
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
