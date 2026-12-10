# CyberSentinel AI — Implementation Plan

**Project Title:** CyberSentinel AI — An Intelligent Cybersecurity Threat Detection, Incident Response and Digital Forensics Framework  
**Tagline:** *Detect. Investigate. Respond. Protect.*

---

## Phase 1: Foundation, Monorepo Setup & Core Connectivity *(Current Phase)*

**Objectives:**
- Initialize scalable monorepo folder layout (`frontend/`, `backend/`, `ml/`, `supabase/`, `automation/`, `security-lab/`, `docs/`).
- Initialize Next.js (App Router, TypeScript, Tailwind CSS, Shadcn UI conventions, Motion, Recharts, Lucide React) with ESLint & Prettier.
- Initialize FastAPI modular backend (Pydantic v2, SQLAlchemy 2.x, structured logging, CORS) with `pytest` & `ruff`.
- Create dependency manifests and lockfiles (`package-lock.json`, `requirements.txt`, `requirements.lock`).
- Create `.env.example` templates and a strict `.gitignore`.
- Create Dockerfiles (`frontend/`, `backend/`, `ml/`) and root `docker-compose.yml`.
- Implement `GET /api/v1/health` and verify live end-to-end Frontend <-> Backend communication locally.
- Author architecture and database planning documentation (`docs/` and `supabase/migrations/0001_initial_schema.sql`).
- Create initial Git checkpoint.

---

## Phase 2: Database Provisioning, Supabase Auth & RBAC

**Objectives:**
- Provision Supabase PostgreSQL and apply `0001_initial_schema.sql` with RLS policies.
- Implement SQLAlchemy ORM models and Alembic/Supabase migration workflow in `backend/`.
- Integrate Supabase Auth (JWT verification middleware in FastAPI + Next.js login/session handling).
- Implement Role-Based Access Control (`admin`, `soc_analyst`, `incident_responder`, `viewer`).
- Build core CRUD APIs for Assets, Alerts, Incidents, and Audit Logs.

---

## Phase 3: ML Anomaly Engine & Security Sensor Integrations

**Objectives:**
- Train and serialize Scikit-learn anomaly detection models (`IsolationForest` / ensemble classifiers) using Pandas & NumPy in `ml/`.
- Expose ML scoring endpoints or worker pipelines consumed by `backend/`.
- Integrate **Wazuh** (host telemetry), **Snort** (network IDS alerts), **Nmap** (port/service discovery), and **OWASP ZAP** (DAST scanning) inside `security-lab/`.
- Stream normalized alerts and risk scores to the Next.js SOC dashboard with real-time Recharts telemetry.

---

## Phase 4: Incident Response Automation (n8n) & Digital Forensics

**Objectives:**
- Deploy n8n SOAR playbooks in `automation/` for automated alert enrichment, notification routing, and host containment triggers.
- Build Digital Forensics evidence vault (`forensic_artifacts`) with SHA-256 verification and chain-of-custody timeline UI.
- Add end-to-end integration tests, security hardening audit, and production deployment readiness.
