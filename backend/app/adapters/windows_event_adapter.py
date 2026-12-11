"""Windows Event Log export adapter (JSON and XML)."""

import json
import xml.etree.ElementTree as ET
from typing import Any, Dict, List

from app.adapters.base import (
    NormalizedEventData,
    normalize_ip,
    normalize_severity,
    normalize_timestamp,
)

_WIN_LEVEL_MAP = {
    "1": "critical",
    "2": "high",
    "3": "medium",
    "4": "info",
    "5": "info",
}


def parse_windows_events(raw_content: str) -> List[NormalizedEventData]:
    """Normalize Windows Event Viewer JSON or XML exports."""
    stripped = raw_content.strip()
    if not stripped:
        return []

    if stripped.startswith("<"):
        return _parse_windows_xml(stripped)

    parsed = json.loads(stripped)
    records: List[Dict[str, Any]] = []
    if isinstance(parsed, list):
        records = [item for item in parsed if isinstance(item, dict)]
    elif isinstance(parsed, dict):
        if isinstance(parsed.get("events"), list):
            records = [item for item in parsed["events"] if isinstance(item, dict)]
        else:
            records = [parsed]

    results: List[NormalizedEventData] = []
    for idx, rec in enumerate(records, start=1):
        event_id = str(rec.get("EventID") or rec.get("event_id") or rec.get("Id") or "")
        level = str(rec.get("Level") or rec.get("LevelDisplayName") or "4")
        severity = (
            _WIN_LEVEL_MAP[level]
            if level in _WIN_LEVEL_MAP
            else normalize_severity(level)
        )
        msg = str(
            rec.get("Message")
            or rec.get("Description")
            or f"Windows EventID {event_id or 'unknown'}"
        )
        results.append(
            NormalizedEventData(
                source="windows_event",
                hostname=str(rec.get("Computer") or rec.get("MachineName") or "") or None,
                source_ip=normalize_ip(rec.get("IpAddress") or rec.get("SourceIP")),
                destination_ip=normalize_ip(rec.get("DestAddress") or rec.get("TargetIP")),
                protocol=str(rec.get("Protocol") or "HOST").upper(),
                event_category=str(rec.get("Channel") or rec.get("LogName") or "windows_security"),
                event_type=msg[:150],
                severity=severity,
                rule_id=f"WinEvent-{event_id}" if event_id else None,
                description=msg,
                raw_event_ref=str(rec.get("EventRecordID") or f"win-json-{idx}"),
                occurred_at=normalize_timestamp(
                    rec.get("TimeCreated") or rec.get("Timestamp")
                ),
                raw_payload=rec,
            )
        )
    return results


def _parse_windows_xml(xml_text: str) -> List[NormalizedEventData]:
    # Wrap multiple Event fragments cleanly if needed
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        root = ET.fromstring(f"<Events>{xml_text}</Events>")

    event_nodes = [root] if root.tag.endswith("Event") else root.findall(".//{*}Event")
    results: List[NormalizedEventData] = []

    for idx, event_el in enumerate(event_nodes, start=1):
        system = event_el.find("./{*}System")
        event_data = event_el.find("./{*}EventData")

        def _sys_text(tag: str) -> str | None:
            if system is None:
                return None
            node = system.find(f"./{{*}}{tag}")
            return node.text.strip() if node is not None and node.text else None

        event_id = _sys_text("EventID")
        level = _sys_text("Level") or "4"
        computer = _sys_text("Computer")
        channel = _sys_text("Channel") or "windows_security"
        record_id = _sys_text("EventRecordID") or f"win-xml-{idx}"

        time_node = system.find("./{*}TimeCreated") if system is not None else None
        system_time = (
            time_node.attrib.get("SystemTime") if time_node is not None else None
        )

        data_map: Dict[str, str] = {}
        if event_data is not None:
            for item in event_data.findall("./{*}Data"):
                key = item.attrib.get("Name", "value")
                data_map[key] = (item.text or "").strip()

        src_ip = normalize_ip(
            data_map.get("IpAddress") or data_map.get("SourceAddress")
        )
        dst_ip = normalize_ip(data_map.get("DestAddress"))
        severity = _WIN_LEVEL_MAP.get(level, normalize_severity(level))
        desc = (
            data_map.get("CommandLine")
            or data_map.get("TargetUserName")
            or f"Windows {channel} EventID {event_id or '0'}"
        )

        results.append(
            NormalizedEventData(
                source="windows_event",
                hostname=computer,
                source_ip=src_ip,
                destination_ip=dst_ip,
                protocol="HOST",
                event_category=channel,
                event_type=f"EventID {event_id}: {desc}"[:150],
                severity=severity,
                rule_id=f"WinEvent-{event_id}" if event_id else None,
                description=desc,
                raw_event_ref=record_id,
                occurred_at=normalize_timestamp(system_time),
                raw_payload={"event_id": event_id, "channel": channel, "data": data_map},
            )
        )
    return results
