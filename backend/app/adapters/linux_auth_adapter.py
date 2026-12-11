"""Linux authentication log (/var/log/auth.log & syslog) adapter."""

import re
from typing import List

from app.adapters.base import NormalizedEventData, normalize_ip, normalize_timestamp

_LINUX_AUTH_RE = re.compile(
    r"^(?P<ts>[A-Z][a-z]{2}\s+\d+\s+\d{2}:\d{2}:\d{2}|\d{4}-\d{2}-\d{2}T\S+)\s+"
    r"(?P<host>[A-Za-z0-9._-]+)\s+"
    r"(?P<proc>[A-Za-z0-9._-]+)(?:\[(?P<pid>\d+)\])?:\s+(?P<msg>.+)$"
)
_IP_EXTRACT_RE = re.compile(r"\bfrom\s+(\d{1,3}(?:\.\d{1,3}){3})\b")


def parse_linux_auth_logs(raw_content: str) -> List[NormalizedEventData]:
    """Normalize Linux auth.log / sshd / sudo syslog lines."""
    results: List[NormalizedEventData] = []
    for idx, raw_line in enumerate(raw_content.splitlines(), start=1):
        line = raw_line.strip()
        if not line:
            continue

        match = _LINUX_AUTH_RE.match(line)
        if not match:
            continue

        msg = match.group("msg").strip()
        proc = match.group("proc").lower()
        ip_match = _IP_EXTRACT_RE.search(msg)
        src_ip = normalize_ip(ip_match.group(1)) if ip_match else None

        lower_msg = msg.lower()
        if "failed password" in lower_msg or "authentication failure" in lower_msg:
            severity = "high"
            category = "authentication_failure"
            rule_id = "LNX-AUTH-FAIL"
        elif "invalid user" in lower_msg or "break-in attempt" in lower_msg:
            severity = "critical"
            category = "brute_force_attempt"
            rule_id = "LNX-AUTH-INVALID"
        elif "sudo" in proc or "session opened for user root" in lower_msg:
            severity = "medium"
            category = "privilege_escalation"
            rule_id = "LNX-SUDO"
        else:
            severity = "info"
            category = "authentication_info"
            rule_id = "LNX-AUTH-INFO"

        results.append(
            NormalizedEventData(
                source="linux_auth",
                hostname=match.group("host"),
                source_ip=src_ip,
                destination_ip=None,
                protocol="SSH" if "ssh" in proc else "LOCAL",
                event_category=category,
                event_type=msg[:150],
                severity=severity,  # type: ignore[arg-type]
                rule_id=rule_id,
                description=msg,
                raw_event_ref=f"linux-auth-{idx}",
                occurred_at=normalize_timestamp(match.group("ts")),
                raw_payload={"process": proc, "pid": match.group("pid"), "raw_line": line},
            )
        )
    return results
