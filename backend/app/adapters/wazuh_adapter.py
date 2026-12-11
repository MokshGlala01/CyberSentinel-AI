"""Wazuh SIEM JSON log adapter."""

import json
from typing import Any, Dict, List

from app.adapters.base import (
    NormalizedEventData,
    normalize_ip,
    normalize_severity,
    normalize_timestamp,
)


def parse_wazuh_logs(raw_content: str) -> List[NormalizedEventData]:
    """Normalize Wazuh JSON or NDJSON alert records."""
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

    results: List[NormalizedEventData] = []
    for idx, rec in enumerate(records, start=1):
        rule = rec.get("rule") if isinstance(rec.get("rule"), dict) else {}
        agent = rec.get("agent") if isinstance(rec.get("agent"), dict) else {}
        data = rec.get("data") if isinstance(rec.get("data"), dict) else {}
        mitre = rule.get("mitre") if isinstance(rule.get("mitre"), dict) else {}

        rule_id = str(rule.get("id") or rec.get("rule_id") or "") or None
        groups = rule.get("groups") if isinstance(rule.get("groups"), list) else []
        category = str(groups[0]) if groups else "host_intrusion"
        description = str(
            rule.get("description")
            or rec.get("description")
            or rec.get("full_log")
            or "Wazuh security alert"
        )
        mitre_ids = mitre.get("id") if isinstance(mitre.get("id"), list) else []
        mitre_tactics = mitre.get("tactic") if isinstance(mitre.get("tactic"), list) else []

        results.append(
            NormalizedEventData(
                source="wazuh",
                hostname=str(agent.get("name") or rec.get("hostname") or "") or None,
                source_ip=normalize_ip(data.get("srcip") or rec.get("src_ip")),
                destination_ip=normalize_ip(
                    data.get("dstip") or agent.get("ip") or rec.get("dst_ip")
                ),
                protocol=str(data.get("protocol") or rec.get("protocol") or "TCP").upper(),
                event_category=category,
                event_type=description[:150],
                severity=normalize_severity(rule.get("level") or rec.get("severity")),
                rule_id=rule_id,
                description=description,
                raw_event_ref=str(rec.get("id") or f"wazuh-line-{idx}"),
                occurred_at=normalize_timestamp(rec.get("timestamp")),
                mitre_tactic=str(mitre_tactics[0]) if mitre_tactics else None,
                mitre_technique=str(mitre_ids[0]) if mitre_ids else None,
                raw_payload=rec,
            )
        )
    return results
