# CyberSentinel AI — Security Integrations & Isolated VirtualBox Lab

This document details the Phase 7 **Wazuh SIEM**, **Snort Network IDS**, and **isolated VirtualBox security lab** architecture, least-privilege credentials, TLS certificate verification requirements, and verified vs. pending integration status.

---

## 1. Integration Status Matrix (Verified vs. Pending)

| Integration / Component | Implementation Status | Verified Scope | Notes / Pending Work |
| --- | --- | --- | --- |
| **Wazuh Indexer Connector (`:9200`)** | Implemented & Unit-Verified | BasicAuth + strict TLS (`WAZUH_CA_CERT` or system CA), `_cluster/health`, incremental `@timestamp` `_search`, general alerts, `syscheck` FIM events, auth events, CVEs, SHA-256 deduplication | Verified via mocked `httpx.MockTransport` & FastAPI Pytest suite (`tests/test_phase7_wazuh_snort.py`). Live VM validation requires a running VirtualBox Wazuh node on `192.168.56.10`. |
| **Wazuh Server API Connector (`:55000`)** | Implemented & Unit-Verified | JWT authentication (`POST /security/user/authenticate?raw=true`), `/manager/info`, `/agents` inventory & status sync (`assets` + `agents`), `/vulnerability/{agent_id}` sync (`vulnerability_findings`) | Verified via mocked HTTPS responses; live VirtualBox lab verification pending when lab VMs are booted. |
| **Wazuh Offline Sample Fallback** | Active & Tested | Imports `security-lab/sample-logs/wazuh_sample_alerts.json` cleanly tagged `ingest_source_type="imported"` (`is_synthetic=False`) | Works reliably without live lab credentials. |
| **Snort IDS Connector** | Implemented & Verified | JSON & fast-alert log parsing (`gid:sid:rev`), protocol & src/dst IP normalization, org-configurable `priority -> severity` map, duplicate detection, live sensor heartbeat | Verified via Pytest (`snort_sample_alerts.json` & `.log`); automated daemon tailer on dedicated collector host can push to `POST /api/v1/integrations/snort/ingest`. |
| **Network Monitoring & Topology (`/dashboard/network`)** | Active & Verified | Asset inventory, Wazuh/Snort sensor health, protocol distribution, observed event trends, SVG topology built **strictly** from registered assets & observed event IPs | Never fabricates unmonitored links or claims packet visibility without an active sensor. |
| **Nmap Reconnaissance Worker** | Schema / Settings Ready | Integration settings persistence & event adapter (`nmap`) | Active scan orchestration scheduled for **Phase 9**. |
| **OWASP ZAP DAST Worker** | Schema / Settings Ready | Integration settings persistence & event adapter (`owasp_zap`) | Active web vulnerability scan orchestration scheduled for **Phase 9**. |
| **n8n SOAR Automation** | Settings Ready | Integration settings persistence & simulated containment playbooks | Automated webhook orchestration scheduled for **Phase 10**. |

---

## 2. Isolated VirtualBox Lab Architecture

All sensor testing MUST occur inside an isolated **VirtualBox Host-Only Network (`vboxnet0` / `192.168.56.0/24`)** or via bundled offline sample logs in `security-lab/sample-logs/`. **Never expose Wazuh Indexer (`9200`), Wazuh Manager API (`55000`), or Snort collectors to the public internet.**

```mermaid
flowchart LR
    Host["CyberSentinel Backend Host<br/>(192.168.56.1)"]
    subgraph VBox["VirtualBox Host-Only Subnet (192.168.56.0/24 - Isolated)"]
        WazuhVM["Ubuntu Server 24.04 VM<br/>Wazuh Manager (:1514/:55000)<br/>Wazuh Indexer (:9200)<br/>Snort 3 IDS Sensor<br/>IP: 192.168.56.10"]
        EndpointVM["Ubuntu Test Endpoint VM<br/>Wazuh Agent + SSH Test Target<br/>IP: 192.168.56.20"]
    end

    EndpointVM -->|"Agent TLS Telemetry (:1514)"| WazuhVM
    EndpointVM -.->|"Mirrored/Host-Only Packets"| WazuhVM
    Host -->|"HTTPS + Custom CA (:9200 BasicAuth)"| WazuhVM
    Host -->|"HTTPS + Custom CA (:55000 JWT Bearer)"| WazuhVM
    WazuhVM -->|"Signed / Authorized Ingestion Only"| Host
```

### VirtualBox VM Specification (Recommended Academic Lab)

1. **Network Adapter Setup (Both VMs):**
   - **Adapter 1:** Host-Only Adapter (`VirtualBox Host-Only Ethernet Adapter`, subnet `192.168.56.0/24`, DHCP disabled or static assignment).
   - **Adapter 2 (Optional temporary NAT during initial `apt` package installation only):** Disable or disconnect NAT once Wazuh and Snort packages are installed so attack simulations stay 100% air-gapped.
2. **VM 1 — Ubuntu Server (`192.168.56.10`, 4 vCPU, 6–8 GB RAM, 40 GB disk):**
   - Hosts **Wazuh Indexer** (`192.168.56.10:9200`), **Wazuh Server / Manager** (`192.168.56.10:55000` API, `:1514` agent enrollment/telemetry), and **Snort 3** monitoring the host-only interface (`enp0s8`).
3. **VM 2 — Test Endpoint (`192.168.56.20`, 2 vCPU, 2 GB RAM, 20 GB disk):**
   - Hosts **Wazuh Agent** enrolled against `192.168.56.10` with File Integrity Monitoring (`syscheck`) watching test paths (e.g., `/etc/passwd`, `/var/tmp/lab-fim-watch/`) and SSH logs (`/var/log/auth.log`).

---

## 3. Firewall Hardening, TLS Verification & Least-Privilege Credentials

### Firewall Rules on `192.168.56.10` (`ufw`)

Permit ONLY the CyberSentinel backend host (`192.168.56.1`) to access Wazuh APIs, and restrict `:1514/:1515` to the host-only subnet:

```bash
sudo ufw default deny incoming
sudo ufw allow from 192.168.56.1 to any port 9200 proto tcp   # Wazuh Indexer API
sudo ufw allow from 192.168.56.1 to any port 55000 proto tcp  # Wazuh Server API
sudo ufw allow from 192.168.56.0/24 to any port 1514 proto tcp # Wazuh Agent comms
sudo ufw allow from 192.168.56.0/24 to any port 1515 proto tcp # Wazuh Agent enrollment
sudo ufw enable
```

### Export & Configure Trusted Custom CA (`WAZUH_CA_CERT`)

CyberSentinel **never** disables TLS certificate verification (`verify=False` is explicitly rejected in `app/services/wazuh_service.py`). Copy the Wazuh root CA certificate from `192.168.56.10` (`/etc/wazuh-indexer/certs/root-ca.pem`) to your local CyberSentinel host (outside Git tracking, e.g., `backend/certs/wazuh-root-ca.pem`):

```env
WAZUH_INDEXER_URL=https://192.168.56.10:9200
WAZUH_INDEXER_USERNAME=cybersentinel_readonly
WAZUH_INDEXER_PASSWORD=<strong-readonly-indexer-password>
WAZUH_CA_CERT=./certs/wazuh-root-ca.pem

WAZUH_API_URL=https://192.168.56.10:55000
WAZUH_API_USERNAME=cybersentinel_api_ro
WAZUH_API_PASSWORD=<strong-readonly-api-password>
```

### Least-Privilege Read-Only Accounts

- **Wazuh Server API (`:55000`):** Create a dedicated API user in Wazuh Dashboard (**Security → Users / Roles**) bound ONLY to built-in read-only policies (`agent:read`, `manager:read`, `vulnerability:read` — **never** `wazuh-wui` or `admin` in production).
- **Wazuh Indexer (`:9200`):** Create an OpenSearch security role granting `read` & `search` ONLY on `wazuh-alerts-*` and `wazuh-states-vulnerabilities-*` (no write/delete/admin cluster permissions).

---

## 4. Safe Offline Fallback & Sample Logs

When live VirtualBox credentials are unavailable or the lab VM is powered off, authorized Analysts and Administrators can verify full normalization, deduplication, CVE mapping, and topology rendering using the bundled offline logs in `security-lab/sample-logs/`:

- `security-lab/sample-logs/wazuh_sample_alerts.json` → `POST /api/v1/integrations/wazuh/import-sample`
- `security-lab/sample-logs/snort_sample_alerts.json` → `POST /api/v1/integrations/snort/import-sample`
- `security-lab/sample-logs/snort_sample_alerts.log` → `POST /api/v1/integrations/snort/ingest`

All fallback imports are stored with `ingest_source_type="imported"` (`is_synthetic=False`), keeping live sensor telemetry, offline imported logs, and synthetic demo records strictly separated.
