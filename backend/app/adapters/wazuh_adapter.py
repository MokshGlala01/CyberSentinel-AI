"""Wazuh SIEM JSON and Indexer alert adapter."""

import json
from typing import Any, Dict, List

from app.adapters.base import (
    NormalizedEventData,
    normalize_ip,
    normalize_severity,
    normalize_timestamp,
)


def _derive_wazuh_category(groups: List[Any], rec: Dict[str, Any]) -> str:
    """Map Wazuh rule groups and syscheck blocks into canonical SOC categories."""
    normalized_groups = {str(g).strip().lower() for g in groups if str(g).strip()}

    if isinstance(rec.get("syscheck"), dict) or normalized_groups & {
        "syscheck",
        "syscheck_entry_modified",
        "syscheck_entry_added",
        "syscheck_entry_deleted",
        "syscheck_file",
        "fim",
    }:
        return "file_integrity"

    if normalized_groups & {
        "authentication_failed",
        "authentication_failures",
        "authentication_success",
        "invalid_login",
        "sshd",
        "pam",
        "sudo",
        "win_authentication_failed",
    }:
        return "authentication"

    if normalized_groups & {"vulnerability-detector", "vulnerability"} or isinstance(
        rec.get("vulnerability"), dict
    ):
        return "vulnerability"

    if normalized_groups & {"ids", "network", "suricata", "snort", "firewall"}:
        return "network_intrusion"

    if normalized_groups:
        return str(groups[0]).strip().lower()
    if rec.get("category"):
        return str(rec["category"]).strip().lower()
    return "host_intrusion"


def wazuh_record_to_normalized(rec: Dict[str, Any], idx: int = 1) -> NormalizedEventData:
    """Convert a single Wazuh alert or OpenSearch `_source` record to NormalizedEventData."""
    source_doc = rec.get("_source") if isinstance(rec.get("_source"), dict) else rec
    rule = source_doc.get("rule") if isinstance(source_doc.get("rule"), dict) else {}
    agent = source_doc.get("agent") if isinstance(source_doc.get("agent"), dict) else {}
    data = source_doc.get("data") if isinstance(source_doc.get("data"), dict) else {}
    mitre = rule.get("mitre") if isinstance(rule.get("mitre"), dict) else {}
    syscheck = source_doc.get("syscheck") if isinstance(source_doc.get("syscheck"), dict) else {}

    rule_id = str(rule.get("id") or source_doc.get("rule_id") or "") or None
    groups = rule.get("groups") if isinstance(rule.get("groups"), list) else []
    category = _derive_wazuh_category(groups, source_doc)

    description = str(
        rule.get("description")
        or source_doc.get("description")
        or (
            f"FIM {syscheck.get('event', 'change')}: {syscheck.get('path')}"
            if syscheck.get("path")
            else ""
        )
        or source_doc.get("full_log")
        or "Wazuh security alert"
    )
    mitre_ids = mitre.get("id") if isinstance(mitre.get("id"), list) else []
    mitre_tactics = mitre.get("tactic") if isinstance(mitre.get("tactic"), list) else []

    raw_ts = (
        source_doc.get("@timestamp") or source_doc.get("timestamp") or source_doc.get("occurred_at")
    )
    raw_ref = str(rec.get("_id") or source_doc.get("id") or f"wazuh-line-{idx}")

    return NormalizedEventData(
        source="wazuh",
        hostname=str(agent.get("name") or source_doc.get("hostname") or "") or None,
        source_ip=normalize_ip(data.get("srcip") or source_doc.get("src_ip")),
        destination_ip=normalize_ip(
            data.get("dstip") or agent.get("ip") or source_doc.get("dst_ip")
        ),
        protocol=str(data.get("protocol") or source_doc.get("protocol") or "TCP").upper(),
        event_category=category,
        event_type=description[:150],
        severity=normalize_severity(rule.get("level") or source_doc.get("severity")),
        rule_id=rule_id,
        description=description,
        raw_event_ref=raw_ref,
        occurred_at=normalize_timestamp(raw_ts),
        mitre_tactic=str(mitre_tactics[0]) if mitre_tactics else None,
        mitre_technique=str(mitre_ids[0]) if mitre_ids else None,
        raw_payload=source_doc,
    )


def parse_wazuh_logs(raw_content: str) -> List[NormalizedEventData]:
    """Normalize Wazuh JSON, OpenSearch search response, or NDJSON alert records."""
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
                elif isinstance(obj.get("hits"), dict) and isinstance(
                    obj["hits"].get("hits"), list
                ):
                    records = [i for i in obj["hits"]["hits"] if isinstance(i, dict)]
                else:
                    records = [obj]
        except json.JSONDecodeError:
            for line in stripped.splitlines():
                line = line.strip()
                if line:
                    item = json.loads(line)
                    if isinstance(item, dict):
                        records.append(item)

    return [wazuh_record_to_normalized(rec, idx) for idx, rec in enumerate(records, start=1)]
