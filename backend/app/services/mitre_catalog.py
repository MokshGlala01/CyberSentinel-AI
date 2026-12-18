"""MITRE ATT&CK Enterprise reference catalog and correlation helper."""

from __future__ import annotations

from typing import Dict, List
from uuid import UUID

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.models.soc import SecurityEvent, ThreatIndicator
from app.schemas.phase9 import MitreTechniqueOut

MITRE_CATALOG: List[Dict[str, str]] = [
    {
        "technique_id": "T1190",
        "name": "Exploit Public-Facing Application",
        "tactic": "Initial Access",
        "severity": "critical",
        "description": (
            "Adversaries exploit weaknesses in internet- or DMZ-facing services such as web apps."
        ),
        "mitigations": (
            "Apply timely CVE patches, enforce WAF rules, restrict exposed ports, and isolate DMZ."
        ),
    },
    {
        "technique_id": "T1566",
        "name": "Phishing",
        "tactic": "Initial Access",
        "severity": "high",
        "description": (
            "Delivery of malicious links or attachments via deceptive messages targeting users."
        ),
        "mitigations": (
            "Enforce DMARC/DKIM, inspect suspicious domains via CTI feeds, and train operators."
        ),
    },
    {
        "technique_id": "T1078",
        "name": "Valid Accounts",
        "tactic": "Initial Access",
        "severity": "high",
        "description": (
            "Abuse of legitimate local or cloud credentials to establish unauthorized access."
        ),
        "mitigations": (
            "Mandate phishing-resistant MFA, enforce least-privilege RBAC, and monitor logins."
        ),
    },
    {
        "technique_id": "T1059",
        "name": "Command and Scripting Interpreter",
        "tactic": "Execution",
        "severity": "high",
        "description": (
            "Execution of malicious bash, PowerShell, or Python payloads on monitored endpoints."
        ),
        "mitigations": (
            "Enable PowerShell Constrained Language Mode and collect process audit logs."
        ),
    },
    {
        "technique_id": "T1053",
        "name": "Scheduled Task/Job",
        "tactic": "Persistence",
        "severity": "medium",
        "description": (
            "Abuse of cron, systemd timers, or Windows Task Scheduler to maintain persistence."
        ),
        "mitigations": "Monitor cron/systemd unit modifications via Wazuh syscheck FIM rules.",
    },
    {
        "technique_id": "T1548",
        "name": "Abuse Elevation Control Mechanism",
        "tactic": "Privilege Escalation",
        "severity": "critical",
        "description": (
            "Circumventing sudoers or UAC controls to gain elevated root or SYSTEM privileges."
        ),
        "mitigations": (
            "Audit sudoers rules strictly and alert on unexpected privilege escalation."
        ),
    },
    {
        "technique_id": "T1562",
        "name": "Impair Defenses",
        "tactic": "Defense Evasion",
        "severity": "critical",
        "description": (
            "Disabling host firewalls, logging daemons, or EDR/Wazuh agents to evade detection."
        ),
        "mitigations": (
            "Monitor agent heartbeats continuously and restrict administrative service stops."
        ),
    },
    {
        "technique_id": "T1110",
        "name": "Brute Force",
        "tactic": "Credential Access",
        "severity": "high",
        "description": (
            "Repeated password guessing or credential stuffing against SSH or web login endpoints."
        ),
        "mitigations": (
            "Enforce account lockouts, key-based SSH auth, MFA, and correlation rate limits."
        ),
    },
    {
        "technique_id": "T1003",
        "name": "OS Credential Dumping",
        "tactic": "Credential Access",
        "severity": "critical",
        "description": "Extracting credentials or password hashes from LSASS or /etc/shadow.",
        "mitigations": (
            "Enable Credential Guard, monitor /etc/shadow FIM integrity, and restrict debuggers."
        ),
    },
    {
        "technique_id": "T1046",
        "name": "Network Service Discovery",
        "tactic": "Discovery",
        "severity": "medium",
        "description": (
            "Probing open TCP/UDP ports and service banners across internal or external hosts."
        ),
        "mitigations": (
            "Detect SYN sweeps using Snort IDS rules and enforce micro-segmented firewalling."
        ),
    },
    {
        "technique_id": "T1021",
        "name": "Remote Services",
        "tactic": "Lateral Movement",
        "severity": "high",
        "description": "Using SSH, RDP, or SMB with stolen credentials to pivot between hosts.",
        "mitigations": (
            "Enforce jump-host bastions, segment host-only networks, and audit lateral SSH."
        ),
    },
    {
        "technique_id": "T1071",
        "name": "Application Layer Protocol",
        "tactic": "Command and Control",
        "severity": "high",
        "description": (
            "C2 communications tunneled over HTTP/HTTPS or DNS to adversary infrastructure."
        ),
        "mitigations": (
            "Inspect egress flows via Snort/ML models and block verified malicious IPs."
        ),
    },
    {
        "technique_id": "T1041",
        "name": "Exfiltration Over C2 Channel",
        "tactic": "Exfiltration",
        "severity": "critical",
        "description": (
            "Staging and transferring sensitive data outward over an established C2 channel."
        ),
        "mitigations": (
            "Alert on anomalous outbound byte ratios and block egress to unapproved targets."
        ),
    },
    {
        "technique_id": "T1565.001",
        "name": "Stored Data Manipulation",
        "tactic": "Impact",
        "severity": "high",
        "description": (
            "Unauthorized alteration of configuration files or binaries such as /etc/passwd."
        ),
        "mitigations": (
            "Verify SHA-256 cryptographic integrity and respond promptly to Wazuh FIM alerts."
        ),
    },
]

CATEGORY_MITRE_MAP: Dict[str, tuple[str, str]] = {
    "c2_server": ("Command and Control", "T1071"),
    "malware_hash": ("Execution", "T1059"),
    "phishing_domain": ("Initial Access", "T1566"),
    "scanner_ip": ("Discovery", "T1046"),
    "brute_force": ("Credential Access", "T1110"),
    "exploit_cve": ("Initial Access", "T1190"),
    "malicious_host": ("Command and Control", "T1071"),
}


def infer_mitre_mapping(category: str | None) -> tuple[str, str]:
    """Map an IOC or vulnerability category to a canonical ATT&CK tactic & technique ID."""
    key = (category or "malicious_host").strip().lower()
    return CATEGORY_MITRE_MAP.get(key, ("Initial Access", "T1190"))


def build_mitre_matrix(
    db: Session,
    *,
    organization_id: UUID,
    is_synthetic: bool = False,
) -> List[MitreTechniqueOut]:
    """Return MITRE ATT&CK coverage enriched with org event and IOC observation counts."""
    ev_rows = db.execute(
        select(SecurityEvent.mitre_technique, func.count(SecurityEvent.id))
        .where(
            SecurityEvent.organization_id == organization_id,
            SecurityEvent.is_synthetic.is_(is_synthetic),
            SecurityEvent.mitre_technique.is_not(None),
        )
        .group_by(SecurityEvent.mitre_technique)
    ).all()
    ev_counts = {str(tech).upper(): int(cnt) for tech, cnt in ev_rows if tech}

    ioc_rows = db.execute(
        select(ThreatIndicator.mitre_technique, func.count(ThreatIndicator.id))
        .where(
            ThreatIndicator.organization_id == organization_id,
            ThreatIndicator.is_synthetic.is_(is_synthetic),
            ThreatIndicator.mitre_technique.is_not(None),
        )
        .group_by(ThreatIndicator.mitre_technique)
    ).all()
    ioc_counts = {str(tech).upper(): int(cnt) for tech, cnt in ioc_rows if tech}

    matrix: List[MitreTechniqueOut] = []
    for item in MITRE_CATALOG:
        tid = item["technique_id"]
        ev_total = sum(cnt for k, cnt in ev_counts.items() if k == tid or k.startswith(f"{tid}."))
        ioc_total = sum(
            cnt for k, cnt in ioc_counts.items() if k == tid or k.startswith(f"{tid}.")
        )
        matrix.append(
            MitreTechniqueOut(
                technique_id=tid,
                name=item["name"],
                tactic=item["tactic"],
                severity=item["severity"],  # type: ignore[arg-type]
                description=item["description"],
                mitigations=item["mitigations"],
                observed_events_count=ev_total,
                linked_iocs_count=ioc_total,
            )
        )
    return matrix
