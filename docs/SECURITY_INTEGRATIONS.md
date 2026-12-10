# CyberSentinel AI — Security Integrations Blueprint

This document defines how external cybersecurity sensors and scanners integrate into CyberSentinel AI in **Phase 3 & Phase 4**.

| Tool | Category | Integration Mode (Planned) | Output / Normalization Target |
| :--- | :--- | :--- | :--- |
| **Wazuh** | Host SIEM / EDR | Wazuh Manager REST API + Active Response | Host alerts & FIM events -> `alerts` table |
| **Snort** | Network IDS (NIDS) | JSON alert log tailing / syslog collector | Packet/signature alerts -> `alerts` + PCAP metadata |
| **Nmap** | Network Discovery | FastAPI worker invoking XML scan profiles | Open ports & services -> `scan_jobs` + `assets` |
| **OWASP ZAP** | Web App DAST | ZAP Daemon REST API (`zap-api-key`) | Web vulnerabilities -> `scan_jobs` + `alerts` |
| **n8n** | SOAR Automation | Signed webhook triggers from FastAPI | Automated enrichment, notifications, isolation |

## Safety & Governance Controls (Phase 3+)

1. All active scans (`Nmap`, `OWASP ZAP`) require explicit target allowlisting and RBAC authorization (`soc_analyst`, `incident_responder`, or `admin`).
2. Sensor credentials and API keys are never exposed to the browser or committed to Git.
3. Forensic artifacts are hashed (`SHA-256`) at ingestion time with immutable `chain_of_custody` logs.
