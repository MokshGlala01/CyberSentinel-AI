# CyberSentinel AI — 15–20 Minute Academic Video Demonstration Guide

**Project Title:** CyberSentinel AI — An Intelligent Cybersecurity Threat Detection, Incident Response and Digital Forensics Framework  
**Tagline:** *Detect. Investigate. Respond. Protect.*  
**Target Duration:** ~18 minutes (adjustable 15–20 minutes)  
**Prepared & Verified:** 2026-12-23  
**Data Policy:** Strictly synthetic RFC 5737 (`192.0.2.x`, `198.51.100.x`, `203.0.113.x`) telemetry, fictional `demo-*` endpoints, authorized lab XML/JSON reports, and fixed-seed `UNSW-NB15` academic benchmark rows. Never display real credentials, `.env` files, or API keys on camera.

---

## 1. Pre-Recording Checklist (Complete 10 Minutes Before Recording)

### A. Required Production / Cloud Steps (If Recording Live on Vercel + Render)
1. **Supabase Cloud SQL Editor:** Verify migration `015_organization_invitations.sql` is applied (**verified present** on `2026-12-23`). Run [016_synthetic_dataset_isolation.sql](file:///c:/Users/Dell/Desktop/CyberSentinel-AI/supabase/migrations/016_synthetic_dataset_isolation.sql) (non-destructive `ADD COLUMN IF NOT EXISTS is_synthetic BOOLEAN NOT NULL DEFAULT FALSE`).
2. **Render Environment Variables:**
   - Ensure latest `main` (including commit `5a5b53e` + the `gemini-3.5-flash-lite` update) is deployed so `/api/v1/demo-dataset/*` is live.
   - Set `ENVIRONMENT=production` and `DEBUG=false` (as of `2026-12-23T16:06Z`, Render reported `"environment": "development"`).
   - Set `GEMINI_MODEL=gemini-3.5-flash-lite` (Google returned HTTP `404` for `gemini-2.5-flash` on the current key; `gemini-3.5-flash-lite` returned HTTP `200`).
   - Confirm `CORS_ORIGINS=https://cyber-sentinel-ai-phi.vercel.app,http://localhost:3000`.
3. **Seed Demo Dataset (Live Organization Mode):** Sign in to `https://cyber-sentinel-ai-phi.vercel.app` as `ADMINISTRATOR` (`mokshgala.ijs18@gmail.com` in **CyberSentinel AI**, `3267324c-a726-4b40-b264-58ca1742895c`), open `/dashboard/settings`, and click **Load Demo Dataset**.
4. **Optional Local n8n Notification Demo:** Docker container `n8n` is healthy on `http://localhost:5678` (`/healthz` → `200`), but its Webhook node currently returns `401 Unauthorized` due to HTTP Basic Auth. Disable Basic Auth on the Webhook node (or configure matching credentials) before attempting live delivery in Scene 10.
5. **Screen & Browser Setup:**
   - Resolution: `1920x1080` at `100%`–`110%` browser zoom; close unrelated tabs, hide bookmarks bar, and mute OS notifications.
   - Open a second browser tab ready at `https://cybersentinel-ai-1-1jna.onrender.com/api/v1/health` (or `/docs` Swagger UI).
   - Have File Explorer open to `c:\Users\Dell\Desktop\CyberSentinel-AI\security-lab\` so uploads are effortless.

> **Fallback Option:** If Wi-Fi drops or Render experiences a cold start (`502` while waking/deploying), click **Enter Demo Mode** at `/login` or `/demo`. All UI routes, synthetic incidents, filters, and visualizations remain usable without crashing.

---

## 2. Prepared Demonstration Asset Inventory (All Verified On Disk)

| Purpose | File Path (`security-lab/`) | Verified Details |
| :--- | :--- | :--- |
| SIEM JSON import | `sample-logs/sample_events.json` | 3 synthetic Linux/Wazuh records (`DEMO-001`..`DEMO-003`) |
| SIEM CSV import | `sample-logs/sample_siem_events.csv` | **10 rows** parsed cleanly (`parse_csv_logs` verified) |
| Windows Event JSON | `sample-logs/windows_sample_events.json` | **4 records** (`4625`, `4720`, `4624`) parsed cleanly |
| Linux `auth.log` | `sample-logs/linux_auth_sample.log` | **6 syslog lines** (`sshd` failures, key auth, `sudo`) parsed cleanly |
| Wazuh offline alerts | `sample-logs/wazuh_sample_alerts.json` | Offline fallback FIM & auth alert fixture |
| Snort offline alerts | `sample-logs/snort_sample_alerts.json` / `.log` | Offline fallback IDS alert fixture |
| Forensic original | `evidence/forensic_demo_auth_dump.log` | SHA-256: `bda58a740d6cc0a1423a1f4832aac14f0ab4250ae5e0ee5bd5135d0785c5f70a` |
| Forensic tampered copy | `evidence/forensic_demo_auth_dump_tampered.log` | SHA-256: `91b2b5fc917b63bd8e73ab1ed72c4e251a0cee4890ec75cfa8d363a5b1474ef8` |
| Alternate short pair | `test-evidence.txt` / `modified-evidence.txt` | Original: `3c4d96f463c8d4aa072a94e9a13f1ff1dc988febd41efc83e3a998e7a0dc5c4f`<br>Modified: `a270da2e63031a5849cc00814c7228575c63acf8254612fa4833157e82da8447` |
| Checksum manifest | `evidence/SHA256SUMS.txt` | Reference SHA-256 digests for all 4 evidence files |
| ML compatible CSV | `sample-ml/unsw_nb15_demo_flows.csv` | **12 unbiased rows** (`seed=42`, 6 Normal + 6 Attack, exact 34 features) |
| ML answer key | `sample-ml/unsw_nb15_demo_flows_ground_truth.csv` | Presenter reference (`Normal:6, Generic:3, Backdoor:1, Exploits:1, Fuzzers:1`) |
| ML negative guard test | `sample-ml/incompatible_wazuh_alert.csv` | Rejected with `HTTP 422`: missing 34 UNSW-NB15 features |
| Nmap lab XML | `nmap/demo_lab_nmap_scan.xml` | XXE-free `<nmaprun>` for `192.0.2.10` (`22, 80, 443, 8080`) |
| OWASP ZAP lab JSON | `owasp-zap/demo_lab_zap_report.json` | 3 synthetic header/cookie findings on `http://192.0.2.10:8080` |
| Sample Incident PDF | `reports/sample_incident_report.pdf` | **3,858 bytes**, rendered via ReportLab `report_center_service._render_pdf` |
| Sample Forensic PDF | `reports/sample_forensic_report.pdf` | **4,352 bytes**, rendered via ReportLab `forensic_report_service._render_pdf_bytes` |

---

## 3. Scene-by-Scene 18-Minute Recording Script

### Scene 1 — Opening, Vision & Architecture (`0:00 – 1:30`)
- **Route:** `/` → `/about` → `/demo`
- **Action:** Show the animated hero section, CyberSentinel AI shield emblem, dark cybersecurity theme, 3D globe visualization, and technology stack overview. Briefly toggle light/dark theme and press `Ctrl+K` later inside the dashboard.
- **Voice-Over Script:**
  > "Hello everyone. Today we are presenting **CyberSentinel AI — An Intelligent Cybersecurity Threat Detection, Incident Response and Digital Forensics Framework**. Its mission is simple: *Detect, Investigate, Respond, Protect.* Built as a modular full-stack platform using Next.js, TypeScript, FastAPI, Supabase PostgreSQL with Row Level Security, Scikit-learn, ReportLab, Google Gemini, and n8n, CyberSentinel AI unifies SIEM monitoring, alert correlation, incident response, tamper-evident digital forensics, ML anomaly detection, threat intelligence, and automated reporting inside one role-governed SOC workspace. All demonstrations today use clearly labeled synthetic RFC 5737 data and authorized lab fixtures — never real compromise data."
- **Expected Output:** Landing page renders cleanly with zero console errors.

---

### Scene 2 — Production Health, Auth, Organization Membership & RBAC (`1:30 – 3:15`)
- **Route:** `https://cybersentinel-ai-1-1jna.onrender.com/api/v1/health` → `/login` → `/dashboard/onboarding` (mention) → `/dashboard/users`
- **Action:**
  1. Show live backend JSON (`status: "healthy"`, `api: "ok"`, `database: "connected"`, `schema_status: "ready"`, `supabase_auth: "configured"`).
  2. Sign in as `ADMINISTRATOR` (`mokshgala.ijs18@gmail.com`) on Vercel (`/login`).
  3. Show header pills: **`Auth: Active`**, **`Realtime: Live`** (or non-crashing amber standby tooltip if WS is unavailable), and the organization name **CyberSentinel AI**.
  4. Visit `/dashboard/users` to show RBAC roles (`administrator`, `soc_analyst`, `viewer`) and the email-bound, single-use hashed invitation system.
- **Voice-Over Script:**
  > "Authentication is enforced via Supabase Auth with ES256 JWKS verification in FastAPI. Every query is strictly scoped to the caller's active organization using server-side RBAC and PostgreSQL Row Level Security. Newly registered users cannot self-assign admin rights or join existing tenants — they must accept an email-bound, single-use SHA-256-hashed invitation or create their own isolated tenant. Notice our live health endpoint separates API availability from database readiness without leaking connection strings or credentials."
- **Expected Output:** `/api/v1/health` returns HTTP `200`; header confirms active Auth, API, and Realtime status; `/dashboard/users` shows operator list and **Invite Operator**.

---

### Scene 3 — Synthetic Dataset Seeding & Strict Live/Synthetic Isolation (`3:15 – 4:45`)
- **Route:** `/dashboard/settings` → `/dashboard` (SOC Overview)
- **Action:**
  1. On `/dashboard/settings`, highlight the **Synthetic Demonstration Dataset** card (`Load Demo Dataset` & confirmation-gated `Reset Synthetic Data`). Show the real DB row counts across 14 modules.
  2. Navigate to `/dashboard` (SOC Overview). Toggle between **Live**, **Imported**, and **Synthetic** dataset tabs.
  3. Show that switching to **Live** excludes synthetic records (`is_synthetic = false`), while **Synthetic** displays the RFC 5737 dataset with the amber **Synthetic Demo · RFC 5737** badge.
  4. Navigate rapidly `/dashboard` → `/dashboard/events` → `/dashboard` to prove zero Supabase Realtime channel errors (`RealtimeSocProvider` single-channel architecture).
- **Voice-Over Script:**
  > "To keep demonstrations honest and reproducible, administrators can idempotently seed a complete organization-scoped synthetic dataset — 220 security events, 30+ alerts, 12 incidents, 10 endpoints, 6 agents, 8 forensic cases, 15 evidence records, 20 threat indicators, 25 vulnerability findings, ML predictions, automation logs, and demo audit entries — all tagged with `is_synthetic = true` and deterministic UUIDs. Re-running never duplicates rows, and Reset removes only synthetic records while preserving live data and immutable audit logs. Under the hood, a single centralized `RealtimeSocProvider` registers all org-scoped `postgres_changes` listeners before calling `subscribe()`, eliminating duplicate-channel crashes across React Strict Mode and route changes."
- **Expected Output:** Clean KPI cards, Threat Activity chart, Severity Donut, Incident Status chart, zero `Unable to Render Module` banners, zero `postgres_changes` console errors.

---

### Scene 4 — SIEM Multi-Format Log Ingestion & Deduplication (`4:45 – 6:15`)
- **Route:** `/dashboard/events`
- **Action:**
  1. Upload `security-lab/sample-logs/sample_siem_events.csv` (10 events) via the log import panel.
  2. Re-upload the exact same file once to demonstrate SHA-256 deduplication (`duplicates skipped`).
  3. Upload `security-lab/sample-logs/linux_auth_sample.log` (6 SSH/sudo lines) and `windows_sample_events.json` (4 Windows Event records).
  4. Filter by source (`linux_auth`, `windows_event`), severity (`high`/`critical`), and search `198.51.100.44`. Click **Export CSV** (formula-injection safe).
- **Voice-Over Script:**
  > "Our centralized SIEM normalizes JSON, CSV, Windows Event exports, Linux `auth.log`, Wazuh, and Snort formats into one canonical schema with UTC timestamps and RFC 5737 documentation IPs. Uploading the same CSV twice triggers deterministic SHA-256 deduplication, preventing alert storms and inflated counters. Exports neutralize spreadsheet formula characters like `=`, `+`, `-`, and `@`."
- **Expected Output:** `10` CSV events ingested on first pass, `0` new / `10` duplicates on second pass; `6` Linux and `4` Windows events normalized cleanly; downloadable CSV.

---

### Scene 5 — Alert Correlation & Complete Incident Lifecycle (`6:15 – 8:30`)
- **Route:** `/dashboard/alerts` → `/dashboard/incidents` → `/dashboard/incidents/[id]`
- **Action:**
  1. On `/dashboard/alerts`, show correlated alerts and click **Create Incident from Alert** on a critical SSH/brute-force alert.
  2. On `/dashboard/incidents`, verify the pre-filled **Create Incident Case** modal (11 fields: Title, Description, Severity, Category, Affected Asset, Assignee, Linked Alerts, Detection Source, Investigation Notes, Tags, Initial Status `New`). Click **Create Case**.
  3. Highlight the `All Datasets | Live Only | Synthetic Demo` filter dropdown — switch to `Live Only` then back to `Synthetic Demo` to show charts and KPIs dynamically recompute from the selected dataset.
  4. Click **Open Case** / **Investigate** on the newly created incident. Assign a SOC analyst, add an investigation note, transition **`New → Triaged → Investigating → Containment Proposed`**, show the **Simulated Containment** playbook (requiring human approval — never destructive), and transition to **`Resolved`**.
- **Voice-Over Script:**
  > "CyberSentinel AI correlates repeated authentication failures, FIM changes, and high-severity sensor alerts using versioned, cooldown-protected rules. Analysts can escalate directly from an alert or open a manual incident case. Every case progresses through a six-stage auditable lifecycle: New, Triaged, Investigating, Containment Proposed, Resolved, and Closed. Containment playbooks are simulated by default — the platform never executes destructive host commands without human authorization."
- **Expected Output:** Unique `INC-YYYY-XXXX` generated, counters/charts increment immediately, timeline & audit logs record every transition, read-only `viewer` accounts see a disabled button with explicit explanation.

---

### Scene 6 — Digital Forensics, SHA-256 Tamper Detection & Chain of Custody (`8:30 – 10:45`)
- **Route:** `/dashboard/forensics` → `/dashboard/evidence` → `/dashboard/evidence/[id]`
- **Action:**
  1. Open a synthetic forensic case (or create `FOR-DEMO-2026-0001` linked to the incident).
  2. Upload `security-lab/evidence/forensic_demo_auth_dump.log`. Point out the backend-computed SHA-256:
     `bda58a740d6cc0a1423a1f4832aac14f0ab4250ae5e0ee5bd5135d0785c5f70a`.
  3. Click **Verify Integrity** → **`VERIFIED` (Hash Match)**.
  4. Demonstrate modified-copy detection: upload or verify against `security-lab/evidence/forensic_demo_auth_dump_tampered.log` → distinct digest:
     `91b2b5fc917b63bd8e73ab1ed72c4e251a0cee4890ec75cfa8d363a5b1474ef8` (**Mismatch!**). (You can also show `Get-FileHash security-lab\evidence\*.log -Algorithm SHA256` side-by-side in a terminal for 5 seconds!)
  5. Open the **Chain of Custody Timeline** showing `GENESIS → hash1 → hash2` append-only hash chaining (protected by a PostgreSQL immutability trigger on `audit_logs` and append-only custody records).
  6. Download the Forensic PDF Report (or display `security-lab/reports/sample_forensic_report.pdf`) highlighting the academic prototype disclaimer.
- **Voice-Over Script:**
  > "Uploaded evidence is strictly validated by type and size, stored under randomized paths in private Supabase Storage with short-lived signed URLs, never executed, and never auto-sent to external AI providers. Every artifact receives a server-side SHA-256 digest. Even changing one phrase inside the log produces a completely different hash, immediately flagging tampering. Chain-of-custody entries link cryptographically from `GENESIS` onward so historical modifications break the chain. As clearly stated in our ReportLab PDF output, this academic prototype offers tamper-evident integrity tracking rather than guaranteed courtroom admissibility."
- **Expected Output:** Original digest matches (`verified`); tampered file yields distinct SHA-256; PDF opens cleanly showing disclaimer, hash table, and custody chain.

---

### Scene 7 — Endpoints, Wazuh/Snort Connectors & Network Telemetry (`10:45 – 12:00`)
- **Route:** `/dashboard/endpoints` → `/dashboard/network` → `/dashboard/integrations`
- **Action:**
  1. On `/dashboard/endpoints`, show the `All Datasets | Live Only | Synthetic Demo` selector and amber `SYNTHETIC` card badges.
  2. On `/dashboard/network` and `/dashboard/integrations`, explain registered assets, protocol distribution, and honest Wazuh/Snort connector status (offline sample fallback verified via `wazuh_sample_alerts.json` and `snort_sample_alerts.json`; live VirtualBox lab VM pending external deployment).
- **Voice-Over Script:**
  > "CyberSentinel AI supports least-privilege, TLS-verified connectors for Wazuh Indexer/Manager and Snort IDS, with offline sample fallbacks so lab analysis continues even without a live sensor VM. We never fabricate packet capture visibility or claim live VM polling when running on offline fixtures."
- **Expected Output:** Asset topology, protocol chart, and connector health panels display cleanly without fabricated live status.

---

### Scene 8 — Machine Learning Threat Detection (`UNSW-NB15`, Real Metrics) (`12:00 – 13:45`)
- **Route:** `/dashboard/ai-detection`
- **Action:**
  1. Read the **actual** evaluation metrics from `ml/models/evaluation_metrics.json` (trained `2026-12-17`, fixed seed `42`, `82,332` test flows):
     - **Random Forest (`v1.0.0`, Supervised):** Accuracy **`85.50%`**, Precision **`80.18%`**, Recall **`97.84%`**, F1 **`88.14%`**, ROC-AUC **`0.9779`**, FPR **`29.63%`** (`TN=26,036`, `FP=10,964`, `FN=977`, `TP=44,355`, `7.08s` train time).
     - **Isolation Forest (`v1.0.0`, Unsupervised):** Accuracy **`73.13%`**, Precision **`78.46%`**, Recall **`70.58%`**, F1 **`74.31%`**, ROC-AUC **`0.7863`**, FPR **`23.74%`** (`TN=28,217`, `FP=8,783`, `FN=13,338`, `TP=31,994`, threshold `0.4719`, `1.59s` train time).
  2. Upload `security-lab/sample-ml/unsw_nb15_demo_flows.csv` (12 unbiased seed-42 flows: 6 Normal + 6 Attack).
  3. Point out the **real, un-cherry-picked prediction results** verified locally: Random Forest matched **`10/12`** (`6/6` attacks caught with probabilities `0.800–0.999`, `4/6` normal, `2/6` false positives `0.646` and `0.894`); Isolation Forest matched **`6/12`**.
  4. Upload `security-lab/sample-ml/incompatible_wazuh_alert.csv` to trigger the **schema guard** (`HTTP 422: CSV schema mismatch: missing 34 required UNSW-NB15 features`).
- **Voice-Over Script:**
  > "Both ML pipelines use zero-leakage preprocessing fit strictly on UNSW-NB15 training data with a fixed random seed of 42. Notice we disclose real false-positive rates transparently — Random Forest achieves 97.8% recall and 0.9779 ROC-AUC with a 29.6% false-positive rate on the 2015 benchmark, so ML probabilities strictly assist analyst triage and never trigger autonomous blocking. Also notice our schema guard: uploading raw Wazuh host logs lacking the 34 required flow features is explicitly rejected as incompatible rather than fed into garbage-in predictions."
- **Expected Output:** Metrics/ROC/confusion matrix charts render; 12-row CSV returns real probabilities/scores; incompatible CSV displays clear 422 schema mismatch error.

---

### Scene 9 — Threat Intelligence & Authorized Vulnerability Assessment (`13:45 – 15:15`)
- **Route:** `/dashboard/intelligence` → `/dashboard/vulnerabilities` → `/dashboard/scans`
- **Action:**
  1. On `/dashboard/intelligence`, search a documentation IP (`198.51.100.44`) or CVE, show the MITRE ATT&CK matrix, caching, and source attribution (VirusTotal / AbuseIPDB / NVD adapters refuse external evidence uploads and degrade cleanly when offline).
  2. On `/dashboard/vulnerabilities` (or `/dashboard/scans`), verify an authorized RFC 5737 asset (`192.0.2.10` with ownership/authorization confirmation checked), note public IPs are blocked by allowlist guards.
  3. Import `security-lab/nmap/demo_lab_nmap_scan.xml` (4 open lab ports: `22, 80, 443, 8080`) and `security-lab/owasp-zap/demo_lab_zap_report.json` (3 findings: missing CSP, missing `X-Content-Type-Options`, missing `SameSite`).
- **Voice-Over Script:**
  > "Threat intelligence wraps VirusTotal, AbuseIPDB, NVD CVE, and MITRE ATT&CK with input validation, caching, and rate-limit handling. Vulnerability assessment defaults strictly to offline XXE-safe Nmap XML and OWASP ZAP JSON imports. Active checks require explicit ownership confirmation and an allowlisted lab target — public targets and arbitrary shell commands are blocked server-side."
- **Expected Output:** MITRE techniques highlighted; Nmap XML and ZAP JSON import cleanly into `vulnerability_findings` and `scan_jobs`.

---

### Scene 10 — Gemini AI Assistant & n8n Automation Workflows (`15:15 – 16:30`)
- **Route:** `/dashboard/ai-assistant` → `/dashboard/automation`
- **Action:**
  1. Ask the AI Assistant: *"Summarize our critical SSH brute-force incident and recommend defensive investigation steps."* Mention that backend redaction masks keys/tokens before external processing and wraps log text inside `<untrusted_security_data>` prompt-injection guards.
  2. Note honestly whether live Gemini (`gemini-3.5-flash-lite`, verified `HTTP 200` on `2026-12-23`) or the deterministic **Rule-Based Defensive Analysis** fallback answered (depends on whether Render has `GEMINI_MODEL=gemini-3.5-flash-lite` deployed).
  3. Open `/dashboard/automation` to display the 6 importable n8n workflow JSON templates (`automation/workflows/01`–`06`), HMAC-SHA256 webhook signature verification, idempotency keys, retry handling, and delivery history. *(Be transparent: local Docker `n8n` `/healthz` is `200`, while live `POST /webhook/...` currently returns `401 Unauthorized` until Basic Auth on the Webhook node is adjusted.)*
- **Voice-Over Script:**
  > "Our AI Cybersecurity Assistant redacts secrets and treats all logs as untrusted data to resist prompt injection. Every recommendation is labeled as defensive guidance requiring human verification. If Gemini is unavailable or rate-limited, a deterministic rule-based fallback keeps analysts productive. Next, our n8n automation engine provides six ready-to-import HMAC-signed workflows for critical alerts, high-risk incidents, daily/weekly summaries, evidence integrity mismatches, and optional WhatsApp notifications."
- **Expected Output:** Structured Markdown defensive response labeled with active provider (`gemini` or `rule_based`); 6 automation templates visible.

---

### Scene 11 — Report Center & Generated PDF Samples (`16:30 – 17:30`)
- **Route:** `/dashboard/reports` (plus open `security-lab/reports/sample_incident_report.pdf` & `sample_forensic_report.pdf`)
- **Action:**
  1. Select report type (Executive Posture / Incident Response / Digital Forensic / ML Evaluation), click **Generate**, preview metadata, and download PDF/CSV.
  2. Show the two pre-generated ReportLab PDFs side by side to emphasize branding, report ID, severity table, SHA-256 digests, custody chain, limitations, and recommendations.
- **Expected Output:** Clean multi-section PDFs render without formatting glitches (`3,858 B` incident sample, `4,352 B` forensic sample).

---

### Scene 12 — Automated Testing Summary & Closing (`17:30 – 18:15`)
- **Route:** Terminal or slide displaying actual verified results (see [test-results.md](file:///c:/Users/Dell/Desktop/CyberSentinel-AI/docs/test-results.md))
- **Verified Counts to Quote (`2026-12-23`):**
  - Backend: `ruff` clean · `pytest` **`43 passed`** (0 failed)
  - ML Package: `ruff` clean · `pytest` **`5 passed`** (`6` expected sklearn constant-feature warnings on tiny fixture)
  - Frontend: Prettier clean · ESLint `0` errors · `next build` **`35/35` routes** · Vitest **`9/9` files, `35/35` tests passed** · Playwright Chromium E2E **`7/7` tests passed** (including **26-route** render/console audit)
- **Voice-Over Script:**
  > "To validate reliability and security, we executed 43 backend Pytest tests covering RBAC, RLS isolation, deduplication, SHA-256 custody chaining, XXE/SSRF protection, ML schema guards, and synthetic dataset reset; 5 ML pipeline tests; 35 frontend Vitest unit/component tests; and 7 Playwright Chromium end-to-end tests including a full 26-route render and console-error audit. CyberSentinel AI demonstrates how modern web engineering, defensive automation, machine learning, and tamper-evident forensics work together safely in one unified platform. Thank you for watching — we are happy to answer questions."

---

## 4. Honest Status Matrix: Verified Working vs. Pending Manual Items

### Verified Working (`2026-12-23`)
- Vercel frontend deployed (`/` HTTP `200`, `/dashboard` protected redirect HTTP `307`).
- Render backend live health (`2026-12-23T16:06Z` HTTP `200`, `database: connected`, `schema_status: ready`, `supabase_auth: configured`, CORS `200 OK` for Vercel origin; momentarily cycled `502` at `16:22Z` during rollover — re-verify before pressing Record).
- Supabase Cloud PostgreSQL connected (`SELECT 1` = `1`), `organization_invitations` (`015`) applied, administrator membership verified (`mokshgala.ijs18@gmail.com` → `CyberSentinel AI`, `administrator`).
- Centralized `RealtimeSocProvider` single `.channel(` architecture — zero `postgres_changes` errors across route switches and React `StrictMode`.
- Organization-scoped idempotent synthetic dataset seeder & confirmation-gated admin reset (verified in Pytest + Vitest + local PG migration `016`).
- SIEM log parsers verified on JSON, CSV (`10`), Windows JSON (`4`), Linux `auth.log` (`6`), Wazuh, and Snort samples.
- Complete incident creation, alert escalation, 6-stage lifecycle, simulated-default playbooks, and `All | Live | Synthetic` dataset filters.
- Forensic SHA-256 hashing, tampered-copy mismatch detection (`forensic_demo_auth_dump.log` vs `_tampered.log`), hash-chained custody, and ReportLab PDF generation (`sample_incident_report.pdf`, `sample_forensic_report.pdf`).
- Real `UNSW-NB15` RF (`85.50%` acc, `0.9779` AUC) & IF (`73.13%` acc, `0.7863` AUC) models, unbiased `seed=42` 12-row CSV verified (`RF 10/12`, `IF 6/12`), and incompatible CSV `422` schema guard.
- Threat intel adapters, XXE-safe Nmap XML (`demo_lab_nmap_scan.xml`), and OWASP ZAP JSON (`demo_lab_zap_report.json`).
- Gemini `gemini-3.5-flash-lite` model verified live **`HTTP 200`** (default updated from deprecated `gemini-2.5-flash`, which returned `404`).
- All 26 public & dashboard routes verified clean in Chromium Playwright E2E.

### Outstanding Limitations & Manual Steps Required
1. **Supabase Cloud Migration `016` Pending:** All 9 `is_synthetic` columns returned `False` on Supabase Cloud during read-only inspection (`2026-12-23`). Run `supabase/migrations/016_synthetic_dataset_isolation.sql` in Supabase Cloud SQL Editor before clicking **Load Demo Dataset** in production.
2. **Render Latest Commit & Env Vars:** Render OpenAPI at `16:06Z` showed `102` paths (`HAS_DEMO_DATASET: False`, `environment: "development"`). Ensure latest `main` (with `5a5b53e` + `gemini-3.5-flash-lite`) is deployed on Render, and set `ENVIRONMENT=production`, `DEBUG=false`, `GEMINI_MODEL=gemini-3.5-flash-lite`.
3. **Local Docker `cybersentinel-backend` Image Age:** Running container (`Up 23 hours`) predates commit `5a5b53e` and `gemini-3.5-flash-lite`; rebuild with `docker compose up -d --build backend` if recording locally instead of on Vercel+Render.
4. **Local `n8n` Webhook Auth (`401`):** `http://127.0.0.1:5678/healthz` returns `200`, but `POST /webhook/cybersentinel/critical-alert` returns `401 Unauthorized` (HTTP Basic Auth enabled on Webhook node). Adjust Webhook node auth before live delivery demos.
5. **Wazuh / Snort Live Lab VM:** Connectors and offline sample imports are verified; no live external VirtualBox Wazuh/Snort VM is reachable in this environment.
6. **External CTI Keys & Windows Python CA Bundle:** Live external VirusTotal, AbuseIPDB, and NVD API calls were not exercised end-to-end inside offline automated tests; on this Windows host, `httpx` required `certifi` CA resolution against local proxy certificates for Gemini probes (Render/Linux uses system `ca-certificates`).
7. **Academic Prototype Scope:** Tamper-evident SHA-256 records do not guarantee courtroom legal admissibility; `UNSW-NB15` (2015) domain shift and `29.63%` RF FPR apply; containment playbooks remain simulated by default.
8. **Minor Tool Notices:** Third-party `pytest-asyncio` startup warning (`asyncio_default_fixture_loop_scope`) in backend tests; transient sandbox `EPERM` lookup notice on `C:\Users\Dell\package.json` during Vitest runs (all `35/35` tests pass); `pip-audit` not bundled inside `backend/.venv`.
