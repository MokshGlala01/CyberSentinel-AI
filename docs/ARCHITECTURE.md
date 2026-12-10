# CyberSentinel AI — System Architecture

> **Tagline:** Detect. Investigate. Respond. Protect.

## 1. High-Level Overview

CyberSentinel AI is structured as a modular monorepo combining a modern SOC web console, a Python FastAPI orchestration layer, a Scikit-learn anomaly detection engine, Supabase PostgreSQL + Auth, n8n SOAR automation, and containerized security sensors (Wazuh, Snort, Nmap, OWASP ZAP).

```
+-----------------------------------------------------------------------+
|                        Frontend (Next.js App Router)                  |
|  React + TypeScript + Tailwind CSS + Shadcn UI + Motion + Recharts    |
+-----------------------------------+-----------------------------------+
                                    | HTTPS / REST (JWT via Supabase Auth)
                                    v
+-----------------------------------------------------------------------+
|                       Backend API (FastAPI / Python)                  |
|  Auth Middleware | Telemetry Ingestion | Incident API | Scan Service  |
+----------+------------------------+------------------------+----------+
           |                        |                        |
           v                        v                        v
+-------------------+   +-----------------------+   +-------------------+
| Supabase Postgres |   |   ML Engine (ml/)     |   |  n8n Automation   |
| + Supabase Auth   |   | Scikit-learn / Pandas |   | SOAR Playbooks    |
+-------------------+   +-----------------------+   +---------+---------+
                                                              |
           +------------------------+-------------------------+
           |                        |                         |
           v                        v                         v
+-------------------+   +-----------------------+   +-------------------+
| Wazuh SIEM / EDR  |   | Snort NIDS            |   | Nmap & OWASP ZAP  |
+-------------------+   +-----------------------+   +-------------------+
```

## 2. Monorepo Directory Responsibilities

| Directory | Responsibility | Current Phase |
| :--- | :--- | :--- |
| `frontend/` | Next.js App Router SOC dashboard, interactive telemetry visualizations, health monitor | Phase 1 Active |
| `backend/` | Modular FastAPI core, Pydantic v2 settings/schemas, SQLAlchemy DB layer, `/api/v1/health` | Phase 1 Active |
| `ml/` | Scikit-learn, Pandas, NumPy anomaly detection & risk scoring pipelines | Phase 1 Scaffolded |
| `supabase/` | PostgreSQL DDL migrations, Row-Level Security (RLS), Auth config | Phase 1 Planned |
| `automation/` | n8n SOAR playbooks, enrichment & automated containment webhooks | Phase 1 Scaffolded |
| `security-lab/` | Sandboxed configurations for Wazuh, Snort, Nmap, and OWASP ZAP | Phase 1 Scaffolded |
| `docs/` | Architecture, database schema, and security integration specifications | Phase 1 Active |

## 3. Backend Modular Architecture (`backend/app/`)

- `core/`: Environment configuration (`pydantic-settings`) and structured logging.
- `api/v1/`: Versioned REST routers and dependency injection boundaries.
- `schemas/`: Request/response Pydantic contracts.
- `services/`: Business logic decoupled from HTTP transport.
- `db/`: SQLAlchemy 2.x engine, session lifecycle, and readiness checks.
- `models/`: SQLAlchemy ORM table mappings (populated in Phase 2).

## 4. Security & Credential Boundaries

- All secrets live in `.env` files (gitignored) or secret managers; only `.env.example` templates are committed.
- Frontend only consumes `NEXT_PUBLIC_*` variables (API base URL and Supabase anon key).
- Service-role keys, JWT secrets, database passwords, and scanner API keys remain strictly server-side.
- CORS is explicitly restricted via `CORS_ORIGINS` configuration.
