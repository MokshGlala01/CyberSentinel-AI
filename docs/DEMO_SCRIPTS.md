# CyberSentinel AI — Live Demonstration Scripts (5-Minute & 10-Minute)

> **Preparation Checklist (Before Examiners Arrive):**
> 1. Start backend (`uvicorn app.main:app --host 127.0.0.1 --port 8000`) and frontend (`npm run dev`), OR confirm `docker compose up -d` is healthy.
> 2. Verify `http://127.0.0.1:8000/api/v1/health` shows `"database": "connected"`.
> 3. Open `http://localhost:3000/demo` in Chrome (`1280×800` or full screen).
> 4. Keep `docs/screenshots/` and `docs/ACADEMIC_DIAGRAMS.md` open as fallback visuals in case of network drops.
> 5. Never claim synthetic Demo Mode metrics are real attacks — call them out clearly as **synthetic RFC 5737 demonstration telemetry**.

---

## Script A — 5-Minute Executive Demo (Fast Paced)

| Time | Route / Action | Exact Talking Points |
| :---: | :--- | :--- |
| **0:00–0:40** | `/` (Landing Page) | *"CyberSentinel AI solves SOC tool fragmentation—unifying detection, incident response, forensics, ML, and reporting. Notice the explicit Demo Mode notice and zero-trust architecture tagline: Detect. Investigate. Respond. Protect."* Click **SSH Brute Force** -> **SQLi Edge Exploit** simulator. |
| **0:40–1:20** | `/demo` -> `/dashboard` | Show **API Health** (`connected`), KPI cards, and Recharts threat/severity trends. Mention: *"All live DB tables enforce PostgreSQL Row Level Security (`33/33` tables) with `42` indexes."* |
| **1:20–2:10** | `/dashboard/events` | Filter `Snort` + search `SQL` (shows normalized fields, RFC 5737 IPs, SHA-256 deduplication, CSV formula-safe export). *"Six log adapters normalize everything into one schema while isolating synthetic from live telemetry."* |
| **2:10–2:55** | `/dashboard/incidents` | Click **+ Create Incident Case** (or open an existing case). Walk through the 6-stage lifecycle (`New -> Triaged -> Investigating -> Containment Proposed -> Resolved -> Closed`) and note: *"All 4 defensive playbooks default to simulated containment requiring human approval."* |
| **2:55–3:45** | `/dashboard/forensics` | Highlight Forensic Cases, **SHA-256 Verified**, **Tamper Mismatches**, and append-only hash-chained custody (`prev_hash -> current_hash`). State clearly: *"Tamper-evident academic prototype—not a guarantee of court admissibility."* |
| **3:45–4:30** | `/dashboard/ai-detection` | Share real **UNSW-NB15** held-out results (`82,332` test rows): **Random Forest `85.50%` acc / `97.84%` recall / `0.9779` AUC** (`29.63%` FPR), **Isolation Forest `73.13%` acc / `0.7863` AUC**. Mention `82,984` duplicate rows removed and `Not Evaluated` schema guard for raw logs. |
| **4:30–5:00** | `/dashboard/reports` | Show all **7 ReportLab PDF/CSV report types**, click **Preview**, and close with verified QA totals (`27` backend Pytest, `5` ML Pytest, `21` Vitest, `2` Playwright, `34/34` production routes, zero-secret Git audit). |

---

## Script B — 10-Minute Technical Defense Demo (Deep Dive)

| Time | Route / Action | Exact Talking Points & Highlights |
| :---: | :--- | :--- |
| **0:00–1:00** | `/` & `/login` | Introduce the problem (fragmented SIEM/IDS/forensics, opaque ML, broken custody). Show **SOC Operator Sign In** (`Supabase Auth` + **Continue in Demo Mode**). Explain why `SUPABASE_SECRET_KEY` never enters the frontend. |
| **1:00–1:45** | `/demo` & `http://127.0.0.1:8000/docs` | Confirm live FastAPI health (`database: connected`), open Swagger UI briefly to highlight all **16 versioned `/api/v1/*` routers** and explicit Pydantic v2 schemas. |
| **1:45–2:45** | `/dashboard` & `Ctrl+K` | Show KPI cards, Recharts graphs, theme toggle (dark/light), collapsible sidebar, and **Global Search / Command Palette** (`Ctrl+K`). Explain real DB-backed metrics vs. Demo Mode fallback. |
| **2:45–4:00** | `/dashboard/events` | Click **Import Logs** to show the 6 adapters (`Wazuh`, `Snort`, `Windows Event XML`, `Linux auth`, `JSON`, `CSV`). Demonstrate filtering (`All Severities`, `All Sources`, search) and mention `PgInetAsString` fix for strict PostgreSQL `INET` columns plus formula-safe CSV export. |
| **4:00–5:15** | `/dashboard/alerts` & `/dashboard/incidents` | Explain configurable correlation rules (threshold, sliding window, cooldown, rule versioning). Open **Create Incident Case** -> show the 6-stage lifecycle (`New -> ... -> Closed`), linked alerts, timeline, PIR, and **simulated-default** defensive playbooks with human approval gates. |
| **5:15–6:30** | `/dashboard/forensics` & `/dashboard/evidence` | Walk through case creation, upload validation (allowlisted extensions, traversal rejection, randomized UUID vault keys), backend **SHA-256** digest, recomputed integrity verification, append-only **`chain_of_custody`** hash chain, expiring signed downloads (`nosniff`, `no-store`), and academic non-admissibility disclaimer. |
| **6:30–7:30** | `/dashboard/network` & `/dashboard/integrations` | Show observed asset/agent inventory, protocol distribution, strict TLS/CA Wazuh connector settings, and offline sample fallback. Emphasize private VirtualBox lab isolation (never exposed publicly). |
| **7:30–8:30** | `/dashboard/ai-detection` | Deep-dive into **UNSW-NB15**: `175,341 -> 92,357` deduplicated training rows, train-only preprocessing (`seed=42`), exact RF/IF confusion matrices, ROC-AUC, feature importance (`ackdat`, `tcprtt`, `synack`), FPR (`29.63%`) triage justification, and explicit `Not Evaluated` guard for raw Wazuh/Snort alert text. |
| **8:30–9:20** | `/dashboard/intelligence`, `/dashboard/scans`, `/dashboard/ai-assistant` | Briefly show TTL-cached CTI (no fabricated scores when offline), XXE-safe Nmap XML / ZAP JSON imports + private-lab-only read-only HTTP/TLS checks, and the **AI Assistant** prompt pills (secret redaction, prompt-injection boundary, rule-based fallback). |
| **9:20–10:00** | `/dashboard/automation` & `/dashboard/reports` | Show **6 HMAC-verified n8n workflow templates** (honestly note local `:5678` Webhook Basic Auth must be toggled off for live Step 10.10 delivery), generate/preview a ReportLab PDF, and wrap up with honest limitations, **SDG 9 & SDG 16**, and final QA scorecard (`27 + 5 + 21 + 2` automated tests, `34/34` build routes, responsive `1280/768/390`). |

---

## Offline / Contingency Fallback Notes
- **If backend `:8000` is unreachable:** Stay in `/demo` -> `/dashboard`; every page renders clearly labeled synthetic Demo Mode fallback data with zero crashes.
- **If Gemini / VT / AbuseIPDB / NVD keys are missing or rate-limited:** Show the explicit unavailable banner or rule-based AI fallback—never invent external scores.
- **If n8n `:5678` returns `401`:** Show the downloadable JSON workflow templates (`automation/n8n/*.json`) and the automated HMAC/idempotency test results in `docs/test-results.md`.
