# CyberSentinel AI

> **An Intelligent Cybersecurity Threat Detection, Incident Response and Digital Forensics Framework**  
> **Tagline:** *Detect. Investigate. Respond. Protect.*  
> **Academic Status:** TY B.Tech Capstone Prototype (`v1.0.0`) · Phases 1–12 Implemented

---

## Overview

CyberSentinel AI is a full-stack Security Operations Center (SOC) and Digital Forensics platform built as a modular monorepo. It unifies multi-format SIEM log ingestion, rule-based alert correlation, a 6-stage incident response workflow with simulated-by-default defensive playbooks, tamper-evident SHA-256 chain-of-custody evidence management, Wazuh/Snort connectors, reproducible UNSW-NB15 machine learning models, cyber threat intelligence, authorized vulnerability report imports, a guarded AI assistant, n8n SOAR automation templates, and ReportLab PDF/CSV report generation.

> **Academic & Safety Disclaimer:** CyberSentinel AI is an academic prototype. Forensic SHA-256 hash chaining provides *tamper-evident* records but does **not** guarantee legal admissibility. All containment actions default to **simulated mode** requiring human approval, active vulnerability checks are restricted to explicitly authorized private/lab hosts, and Demo Mode uses synthetic telemetry (RFC 5737 IPs) clearly separated from live monitoring data.

---

## Key Features

- **Centralized SIEM Monitoring:** JSON, CSV, Windows Event XML, Linux auth, Wazuh, and Snort ingestion with normalization, SHA-256 deduplication, search/filter/pagination, formula-safe CSV export, and isolated live/imported/synthetic modes.
- **Alert Correlation & Incident Response:** Configurable correlation rules with thresholds, windows, cooldowns, and versioning; 6-stage lifecycle (`New -> Triaged -> Investigating -> Containment Proposed -> Resolved -> Closed`), timeline, notes, post-incident review, and 4 simulated-default defensive playbooks.
- **Digital Forensics & Evidence Vault:** Case management linked to incidents, backend SHA-256 hashing, MIME/type validation, path-traversal protection, randomized private storage keys, append-only SHA-256 chain-of-custody ledger, tamper verification, expiring signed downloads, and ReportLab PDF reports.
- **Wazuh SIEM & Snort IDS Connectors:** TLS/CA-verified Wazuh Indexer (`:9200`) & Server API (`:55000`) adapters, Snort fast-alert/JSON ingestion, observed network topology, and offline sample fallbacks.
- **Machine Learning Threat Detection (`ml/`):** Leak-free UNSW-NB15 pipelines for **Random Forest** (`85.50%` accuracy, `0.9779` ROC-AUC) and **Isolation Forest** (`73.13%` accuracy, `0.7863` ROC-AUC), strict 34-feature validation, and `Not Evaluated` guards for incompatible logs.
- **Threat Intelligence & Authorized Assessment:** VirusTotal, AbuseIPDB, NVD CVE v2.0, and MITRE ATT&CK adapters with 15-minute TTL caching; asset ownership confirmation, scan approval gates, XXE-safe Nmap XML & OWASP ZAP JSON imports, and read-only HTTP header/TLS checks on private lab targets.
- **AI SOC Assistant & n8n SOAR Automation:** Server-side Gemini copilot with secret redaction, prompt-injection guardrails, and rule-based fallback; 6 importable n8n workflow JSON templates with HMAC-SHA256 verification and idempotency; ReportLab PDF & CSV Report Center covering 7 report types.
- **Multi-Tenant Zero-Trust Security:** Supabase PostgreSQL (`33` tables, `33/33` RLS enabled, `42` `idx_*` indexes), private `evidence` & `reports` buckets, JWT verification, server-side RBAC (`administrator`, `soc_analyst`, `viewer`), defensive HTTP headers, explicit CORS, and rate limiting.

---

## Technology Stack

| Layer | Technologies |
| :--- | :--- |
| **Frontend** | Next.js `16.5.1` (App Router, Turbopack), React `19`, TypeScript `5`, Tailwind CSS `4`, Shadcn UI / Radix UI, Motion, Recharts, Three.js / R3F, Lucide React |
| **Backend** | Python `3.12+` (Docker targets `3.12-slim`; locally verified on `3.14.10`), FastAPI `0.166.0`, Starlette `1.10.0`, Pydantic v2, SQLAlchemy `2.0`, psycopg v3, ReportLab |
| **Database & Auth** | Supabase PostgreSQL (RLS + Realtime + Private Storage), Supabase Auth (JWT + RBAC), local PostgreSQL compatible |
| **Machine Learning** | Scikit-learn, Pandas, NumPy, PyArrow, Joblib (`UNSW-NB15` dataset) |
| **Security & SOAR** | Wazuh SIEM/Indexer, Snort IDS, Nmap XML / OWASP ZAP JSON imports, n8n workflows, optional VirusTotal / AbuseIPDB / NVD / Gemini APIs |
| **Testing & QA** | Pytest, `httpx2` (Starlette TestClient), Ruff, Vitest `5.1.2`, React Testing Library, Playwright `1.66.1`, Prettier, ESLint |

---

## Architecture Overview

```mermaid
flowchart LR
    U[SOC Operator / Browser] -->|HTTPS| FE["Next.js 16 Frontend\n(Vercel / Docker)"]
    FE -->|REST + Bearer JWT| API["FastAPI Backend\n(/api/v1/*)"]
    FE -->|Auth + Realtime| SA["Supabase Auth & Realtime"]
    API --> DB[("PostgreSQL (33 tables)\nRLS + Audit + Custody")]
    API --> ST["Private Storage Vault\n(evidence / reports)"]
    API --> ML["ML Artifacts (ml/models)\nUNSW-NB15 RF & IF"]
    API -->|Optional Server Keys| EXT["CTI & AI APIs\n(VT / AbuseIPDB / NVD / Gemini)"]
    API -->|HMAC Webhook| N8N["n8n SOAR (Private Lab)\n127.0.0.1:5678"]
    LAB["Isolated VirtualBox Lab\nWazuh · Snort · Nmap/ZAP"] -->|TLS / Offline Logs| API
```

See [docs/ACADEMIC_DIAGRAMS.md](docs/ACADEMIC_DIAGRAMS.md) for all 11 architecture, UML, DFD, ML, incident, custody, and deployment diagrams.

---

## Application Screenshots

Actual captures recorded in Demo Mode during headless Chromium verification (`docs/screenshots/`):

| Operator Sign-In Portal | Incident Response Cases |
| :---: | :---: |
| ![SOC Operator Sign In Portal](docs/screenshots/login-portal.png) | ![Incident Response Management Desktop](docs/screenshots/incidents-desktop.png) |

| Centralized SIEM Security Events (220 Synthetic) | Monitored Endpoints & Agents |
| :---: | :---: |
| ![SIEM Security Events Explorer](docs/screenshots/events-siem.png) | ![Monitored Endpoints and Sensor Agents](docs/screenshots/endpoints-agents.png) |

| Digital Forensic Cases & SHA-256 Status | Mobile Report Generation Center (`390px`) |
| :---: | :---: |
| ![Forensic Investigation Cases](docs/screenshots/forensics-cases.png) | ![Mobile Report Generation Center](docs/screenshots/reports-mobile.png) |

---

## Monorepo Structure

```text
CyberSentinel-AI/
├── frontend/          # Next.js 16 App Router SOC console, Vitest & Playwright suites, vercel.json
├── backend/           # Modular FastAPI API (/api/v1/*), SQLAlchemy models, ReportLab, Pytest
├── ml/                # UNSW-NB15 preprocessing, Random Forest & Isolation Forest pipelines
├── supabase/          # PostgreSQL migrations (001–014), RLS policies, private buckets & seed.sql
├── automation/        # 6 importable n8n workflow JSONs + .env.example
├── security-lab/      # Harmless Wazuh/Snort sample logs & VirtualBox lab references
├── docs/              # Architecture, deployment, QA, security review, TY B.Tech report & diagrams
├── docker-compose.yml # Core stack + optional private-lab n8n profile
└── PROJECT_STATUS.md  # Final Phase 1–12 completion matrix
```

---

## Installation & Quick Start

### Prerequisites
- **Node.js** `20+` (LTS) and **npm** `10+`
- **Python** `3.12+`
- **PostgreSQL `15+`** or a **Supabase** project
- **Docker Desktop** (optional)

### 1. Environment Configuration
Copy templates (never commit real `.env` files):

```powershell
Copy-Item backend/.env.example backend/.env
Copy-Item frontend/.env.example frontend/.env.local
```

Key **Frontend** variables (`frontend/.env.local`):
- `NEXT_PUBLIC_APP_NAME` — Application title (`CyberSentinel AI`)
- `NEXT_PUBLIC_API_URL` — FastAPI base URL (e.g., `http://localhost:8000/api/v1`)
- `NEXT_PUBLIC_SUPABASE_URL` — Supabase project URL
- `NEXT_PUBLIC_SUPABASE_PUBLISHABLE_KEY` — Public anon/publishable key *(safe for browser with RLS)*

Key **Backend** variables (`backend/.env` — server-side only):
- `DATABASE_URL`, `SUPABASE_URL`, `SUPABASE_SECRET_KEY`, `SUPABASE_JWT_SECRET`, `CORS_ORIGINS`
- Optional integrations: `WAZUH_*`, `VIRUSTOTAL_API_KEY`, `ABUSEIPDB_API_KEY`, `NVD_API_KEY`, `GEMINI_API_KEY`, `N8N_WEBHOOK_BASE_URL`, `N8N_WEBHOOK_SECRET`, `SMTP_*`, `WHATSAPP_*`

### 2. Database Setup (Supabase / PostgreSQL)
Apply migrations `001` through `014` in order inside `supabase/migrations/` (see [docs/SUPABASE_SETUP.md](docs/SUPABASE_SETUP.md) for full details and storage/auth callback setup).

### 3. Run Backend & Frontend Locally

```powershell
# Terminal 1 — Backend (from backend/)
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
uvicorn app.main:app --reload --host 127.0.0.1 --port 8000

# Terminal 2 — Frontend (from frontend/)
npm ci
npm run dev
```

Or run via **Docker Compose** (core services bound to `127.0.0.1`):
```powershell
docker compose up -d --build
```
See [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md) for Vercel + Docker production preparation and private-lab isolation.

### 4. API Documentation
- Health & Readiness: `http://127.0.0.1:8000/api/v1/health`
- Swagger UI: `http://127.0.0.1:8000/docs`
- ReDoc: `http://127.0.0.1:8000/redoc`

16 versioned routers under `/api/v1/`: `health`, `auth`, `organizations`, `dashboard`, `events`, `correlation`, `soc` (assets/agents/alerts/incidents/playbooks/notifications/integrations/audit-logs), `forensics`, `integrations`, `ml`, `cti`, `assessment`, `ai`, `automation`, `reports`, and `storage`.

---

## Demonstration Mode Instructions

1. Open `http://localhost:3000/demo` (or click **Continue in Demo Mode** on `/login`).
2. Browse all 19 dashboard routes powered by clearly labeled synthetic demonstration data (`RFC 5737` IPs).
3. Walk through: **Events** (filter/import sample logs) -> **Alerts** -> **Incidents** (`Create Incident Case`) -> **Digital Forensics / Evidence** (SHA-256 verification) -> **AI Detection** (UNSW-NB15 metrics) -> **AI Assistant** (rule-based fallback) -> **Reports** (preview/PDF generation).

---

## Testing & Verification Commands

```powershell
# Backend (from backend/)
.\.venv\Scripts\python.exe -m pip check
.\.venv\Scripts\ruff.exe check .
.\.venv\Scripts\python.exe -m pytest -v          # 27 passed

# ML Engine (from ml/)
.\.venv\Scripts\ruff.exe check .
.\.venv\Scripts\pytest.exe -v                    # 5 passed

# Frontend (from frontend/)
npm run format:check
npm run lint
npm run typecheck
npm test                                         # Vitest: 6 files, 21 passed
npm run build                                    # Next.js 16.5.1: 34/34 routes

# Playwright E2E (from frontend/; clear proxy env if shell sets HTTP_PROXY)
npx playwright test --list                       # 2 Chromium homepage specs
npx playwright test
```

Latest verified results: [docs/test-results.md](docs/test-results.md).

---

## Known Limitations & Future Enhancements

- **Known Limitations:** Academic prototype (tamper-evident ≠ court-admissible forensics), simulated-only containment defaults, in-memory rate limiting, live n8n `:5678` webhook currently requires toggling Basic Auth off to accept HMAC callbacks, `pip-audit` not bundled locally, UNSW-NB15 models require 34 flow features (`Not Evaluated` for raw alert text). Full list: [docs/known-limitations.md](docs/known-limitations.md).
- **Future Enhancements:** Redis-backed distributed rate limiting & async Celery/RQ worker queues, modern encrypted-traffic dataset retraining (e.g., CIC-IDS2017/2018 or live enterprise baselines), hardware write-blocker/RFC 3161 trusted timestamping for legal chain-of-custody, multi-region cloud deployment with automated CI/CD (`pip-audit` + Trivy + Playwright CI), and bidirectional SIEM/SOAR active-response approval connectors.

---

## Documentation Index

- **Academic & Delivery:** [TY B.Tech Project Report](docs/PROJECT_REPORT.md) · [11 Academic Diagrams (Mermaid)](docs/ACADEMIC_DIAGRAMS.md) · [15-Slide Presentation Outline](docs/PRESENTATION_OUTLINE.md) · [50+ Viva Q&A](docs/VIVA_QA.md) · [5- & 10-Min Demo Scripts](docs/DEMO_SCRIPTS.md) · [SDG 9 & SDG 16 Mapping](docs/SDG_MAPPING.md)
- **Engineering & Ops:** [Deployment Guide](docs/DEPLOYMENT.md) · [Architecture](docs/ARCHITECTURE.md) · [Database Schema](docs/DATABASE_SCHEMA.md) · [Supabase Setup](docs/SUPABASE_SETUP.md) · [Security Integrations & Lab](docs/SECURITY_INTEGRATIONS.md)
- **QA & Security:** [Testing Guide](docs/testing.md) · [Test Results](docs/test-results.md) · [Security Review](docs/security-review.md) · [Known Limitations](docs/known-limitations.md) · [Project Status](PROJECT_STATUS.md)

## License

See [LICENSE](LICENSE).
