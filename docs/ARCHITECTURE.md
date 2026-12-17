# CyberSentinel AI — System Architecture

> **Tagline:** Detect. Investigate. Respond. Protect.

## 1. High-Level Overview

CyberSentinel AI is structured as a modular monorepo combining a modern SOC web console, a Python FastAPI orchestration layer, reproducible Scikit-learn ML pipelines (Random Forest & Isolation Forest), Supabase PostgreSQL + Auth + Storage + Realtime, isolated Wazuh/Snort sensor connectors, and planned active scanners / n8n SOAR automation.

```text
+-------------------------------------------------------------------------+
|                        Frontend (Next.js App Router)                    |
|   React + TypeScript + Tailwind CSS + Shadcn UI + Motion + Recharts     |
+------------------------------------+------------------------------------+
                                     | HTTPS / REST (JWT via Supabase Auth)
                                     v
+-------------------------------------------------------------------------+
|                       Backend API (FastAPI / Python)                    |
|  Auth/RBAC | SIEM | Correlation & IR | Forensics/PDF | Wazuh/Snort | ML |
+-----------+-------------------------+-------------------------+---------+
            |                         |                         |
            v                         v                         v
+-------------------+   +-------------------------+   +-------------------+
| Supabase Postgres |   |    ML Engine (ml/)      |   | Isolated Sensors  |
| RLS + Vault +     |   | UNSW-NB15 RF & IF       |   | Wazuh Indexer/API |
| Auth + Realtime   |   | Joblib Serialized Pipes |   | & Snort IDS Logs  |
+-------------------+   +-------------------------+   +---------+---------+
```

## 2. Monorepo Directory Responsibilities

| Directory | Responsibility | Current Phase Status |
| :--- | :--- | :--- |
| `frontend/` | Next.js App Router SOC dashboard, 34 routes, SIEM, Incidents, Forensics, Network Topology & AI Detection UI | **Active (Phases 1–8 Complete)** |
| `backend/` | Modular FastAPI core, Pydantic v2 schemas, SQLAlchemy 2.x models, ReportLab PDFs, Wazuh/Snort connectors, `/api/v1/ml/*` | **Active (Phases 1–8 Complete)** |
| `ml/` | Leak-free UNSW-NB15 preprocessing, hyperparameter tuning, RF & IF training, held-out metrics, and schema guards | **Active (Phase 8 Complete)** |
| `supabase/` | PostgreSQL DDL migrations (`001`–`011`), Row-Level Security (RLS), private storage buckets, Realtime, `seed.sql` | **Active (Phases 3–8 Complete)** |
| `security-lab/` | Wazuh & Snort sample logs, isolated VirtualBox lab runbooks, Nmap & OWASP ZAP planned profiles | **Active Wazuh/Snort (Phase 7); Nmap/ZAP Planned (Phase 9)** |
| `automation/` | n8n SOAR playbooks, enrichment & human-approved containment webhooks | **Planned (Phase 9+)** |
| `docs/` | Architecture, DB schema, Supabase setup, and security integration specifications | **Active (Updated through Phase 8)** |

## 3. Backend Modular Architecture (`backend/app/`)

- `core/`: Environment configuration (`pydantic-settings`), exceptions, rate limiting, and structured logging.
- `api/v1/`: Versioned REST routers and dependency injection boundaries (`deps.py`).
- `schemas/`: Request/response Pydantic contracts (`auth`, `events`, `soc`, `correlation`, `forensics`, `integrations`, `ml`).
- `services/`: Business logic decoupled from HTTP transport (SIEM, correlation, incidents/playbooks, forensics/PDF, Wazuh/Snort, ML inference).
- `repositories/`: Organization-scoped database query layers.
- `adapters/`: Multi-format log parsers (`wazuh_adapter`, `snort_adapter`, `json`, `csv`, `windows_event`, `linux_auth`).
- `db/` & `models/`: SQLAlchemy 2.x engine, session lifecycle, readiness checks, and ORM models.

## 4. Security & Credential Boundaries

- All secrets live in `.env` files (gitignored) or secret managers; only `.env.example` templates are committed.
- Frontend only consumes `NEXT_PUBLIC_*` variables (API base URL and Supabase publishable/anon key).
- Service-role keys, JWT secrets, database passwords, and Wazuh integration credentials remain strictly server-side.
- TLS certificate verification is strictly enforced (`WAZUH_CA_CERT` or system CA store; never `verify=False`).
- CORS is explicitly restricted via `CORS_ORIGINS` configuration.
