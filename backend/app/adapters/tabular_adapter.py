"""Generic JSON and CSV log import adapters."""

import csv
import io
import json
from typing import Any, Dict, List

from app.adapters.base import (
    NormalizedEventData,
    normalize_ip,
    normalize_severity,
    normalize_timestamp,
    sanitize_source,
)


def parse_json_logs(raw_content: str) -> List[NormalizedEventData]:
    """Normalize generic JSON array, NDJSON, or single JSON event object."""
    stripped = raw_content.strip()
    if not stripped:
        return []

    records: List[Dict[str, Any]] = []
    if stripped.startswith("["):
        parsed = json.loads(stripped)
        if isinstance(parsed, list):
            records = [item for item in parsed if isinstance(item, dict)]
    elif stripped.startswith("{"):
        try:
            obj = json.loads(stripped)
            if isinstance(obj, dict):
                if isinstance(obj.get("events"), list):
                    records = [i for i in obj["events"] if isinstance(i, dict)]
                else:
                    records = [obj]
        except json.JSONDecodeError:
            for line in stripped.splitlines():
                line = line.strip()
                if line:
                    item = json.loads(line)
                    if isinstance(item, dict):
                        records.append(item)
    else:
        raise ValueError("JSON import must start with '{' or '['.")

    return [
        _normalize_mapping(rec, default_source="json_import", ref_prefix="json", index=idx)
        for idx, rec in enumerate(records, start=1)
    ]


def parse_csv_logs(raw_content: str) -> List[NormalizedEventData]:
    """Normalize CSV security log exports via header mapping."""
    stripped = raw_content.strip()
    if not stripped:
        return []

    reader = csv.DictReader(io.StringIO(stripped))
    if not reader.fieldnames:
        raise ValueError("CSV file is missing a header row.")

    results: List[NormalizedEventData] = []
    for idx, row in enumerate(reader, start=1):
        normalized_row = {
            (k or "").strip().lower(): (v or "").strip()
            for k, v in row.items()
            if k is not None
        }
        results.append(
            _normalize_mapping(
                normalized_row, default_source="csv_import", ref_prefix="csv", index=idx
            )
        )
    return results


def _normalize_mapping(
    rec: Dict[str, Any],
    *,
    default_source: str,
    ref_prefix: str,
    index: int,
) -> NormalizedEventData:
    description = str(
        rec.get("description")
        or rec.get("message")
        or rec.get("event_type")
        or rec.get("title")
        or "Imported security log event"
    )
    category = str(
        rec.get("event_category")
        or rec.get("category")
        or rec.get("event_type")
        or "imported_event"
    )
    return NormalizedEventData(
        source=sanitize_source(rec.get("source"), default=default_source),
        hostname=str(rec.get("hostname") or rec.get("host") or "") or None,
        source_ip=normalize_ip(rec.get("source_ip") or rec.get("src_ip") or rec.get("srcip")),
        destination_ip=normalize_ip(
            rec.get("destination_ip") or rec.get("dst_ip") or rec.get("dstip")
        ),
        protocol=str(rec.get("protocol") or rec.get("proto") or "TCP").upper(),
        event_category=category[:110],
        event_type=str(rec.get("event_type") or description)[:150],
        severity=normalize_severity(rec.get("severity") or rec.get("level")),
        rule_id=str(rec.get("rule_id") or rec.get("rule") or "") or None,
        description=description,
        raw_event_ref=str(rec.get("raw_event_ref") or rec.get("id") or f"{ref_prefix}-{index}"),
        occurred_at=normalize_timestamp(
            rec.get("timestamp") or rec.get("occurred_at") or rec.get("time")
        ),
        mitre_tactic=str(rec.get("mitre_tactic") or "") or None,
        mitre_technique=str(rec.get("mitre_technique") or "") or None,
        raw_payload=rec,
    )
