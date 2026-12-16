# CyberSentinel AI — Security Lab (`security-lab/`)

Dedicated sandboxed configurations, lab runbooks, and offline sample logs for security sensor integrations:

- **Wazuh** (`wazuh/` & `sample-logs/wazuh_sample_alerts.json`): SIEM / EDR host telemetry, `syscheck` FIM alerts, SSH authentication events, and vulnerability findings.
- **Snort** (`snort/` & `sample-logs/snort_sample_alerts.{json,log}`): Network Intrusion Detection System (NIDS) fast-alert & JSON log ingestion.
- **Nmap** (`nmap/`): Network discovery & port/service fingerprinting profiles (Phase 9).
- **OWASP ZAP** (`owasp-zap/`): Automated web application DAST scanning profiles (Phase 9).

## Phase 7 — Offline Sample Fallback Logs (`sample-logs/`)

When the isolated VirtualBox lab (`192.168.56.x`) is offline or live Wazuh credentials are unconfigured, you can safely test end-to-end normalization, deduplication, and topology rendering using the bundled logs in `security-lab/sample-logs/`:

- `wazuh_sample_alerts.json` — Harmless lab & RFC 5737 alerts (SSH brute-force probe, `/etc/passwd` FIM change, CVE-2024-6387 finding, SSH success)
- `snort_sample_alerts.json` — Structured Snort JSON NIDS alerts across TCP, UDP, and ICMP (Priorities 1–4)
- `snort_sample_alerts.log` — Matching Snort fast-alert syslog text lines (`[**] [gid:sid:rev] ...`)
- `sample_events.json` — Phase 4 generalized synthetic JSON test events

See [docs/SECURITY_INTEGRATIONS.md](../docs/SECURITY_INTEGRATIONS.md) for the complete isolated VirtualBox lab setup, firewall hardening, custom CA TLS verification (`WAZUH_CA_CERT`), and least-privilege user configuration.
