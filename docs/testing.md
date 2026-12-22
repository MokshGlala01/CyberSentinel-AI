# CyberSentinel AI — Testing Guide

**Last Updated:** 2026-12-22  
**Scope:** Automated unit/integration tests, static analysis, security checks, production builds, Playwright E2E configuration, and browser-based responsive verification.

---

## 1. Test Environments

| Layer | Tooling | Command |
| :--- | :--- | :--- |
| Backend Lint & Tests | `pip check` + Ruff + Pytest (`FastAPI TestClient` with `httpx2`, isolated SQLite + temp evidence vault) | `cd backend; .\.venv\Scripts\python.exe -m pip check; .\.venv\Scripts\ruff.exe check .; .\.venv\Scripts\python.exe -m pytest -v` |
| ML Lint & Tests | Ruff + Pytest | `cd ml; .\.venv\Scripts\ruff.exe check .; .\.venv\Scripts\pytest.exe -v` |
| Frontend Unit & Component | Vitest `5.1.2` + React Testing Library + jsdom (`tests/**/*.test.{ts,tsx}`, excludes `e2e/**`) | `cd frontend; npm test` |
| Frontend E2E (Playwright) | `@playwright/test` `1.66.1` + Chromium (`e2e/**/*.spec.ts`, HTML reporter) | `cd frontend; npx playwright test --list; npx playwright test` |
| Frontend Format & Lint | Prettier + ESLint | `cd frontend; npm run format:check; npm run lint` |
| Frontend Typecheck & Build | TypeScript (`tsc --noEmit`) + Next.js `16.5.1` Turbopack | `cd frontend; npm run typecheck; npm run build` |
| Dependency Audit | npm audit | `cd frontend; npm audit --audit-level=moderate` |
| Browser Responsive QA | Headless Chromium across `1280x800`, `768x1024`, and `390x844` | Verified against `http://localhost:3000` and `http://127.0.0.1:8000` |

---

## 2. Backend Test Coverage Matrix

- **Auth, RBAC & Tenant Isolation:** `tests/test_auth_rbac.py`
  - Missing/expired JWT rejection (`401`), Viewer/Analyst/Admin RBAC checks (`403`), privilege escalation prevention, cross-organization denial, and audit logging.
- **Health & CORS:** `tests/test_health.py`
  - Root metadata, `/api/v1/health`, CORS header enforcement.
- **SIEM Ingestion & Deduplication:** `tests/test_siem_phase4.py`
  - JSON/CSV/Windows Event/Linux auth/Wazuh/Snort normalization, SHA-256 deduplication, synthetic RFC 5737 IP isolation, agent enrollment, notifications, rate limits.
- **Correlation & Incident Response:** `tests/test_phase5_correlation_incidents.py`
  - Synthetic event -> correlation rule -> alert -> incident -> investigation -> simulated containment -> resolution -> closed + PIR + rule versioning + false-positive handling.
- **Digital Forensics & Custody:** `tests/test_phase6_forensics.py`
  - Case creation, evidence upload, backend SHA-256 hashing, MIME/metadata extraction, randomized storage keys, invalid file rejection, path traversal blocking, chain-of-custody hash linking, tamper detection, signed download tokens, and ReportLab PDF reports.
- **Wazuh & Snort Connectors:** `tests/test_phase7_wazuh_snort.py`
  - Strict TLS/CA verification, health check, incremental sync, offline sample fallbacks, Snort priority mapping, network topology.
- **ML Pipelines & Inference:** `tests/test_phase8_ml.py` + `ml/tests/`
  - UNSW-NB15 34-feature validation, train-only preprocessing, Random Forest / Isolation Forest loading, CSV batch scoring, explicit `Not Evaluated` handling for incompatible logs, zero fabricated metrics.
- **CTI & Authorized Assessment:** `tests/test_phase9_cti_vuln.py`
  - Input validation, missing API key handling, TTL caching, HTTP `429` handling, public-IP blocking on asset authorization, Nmap XML (XXE-safe) & OWASP ZAP JSON imports, remediation updates, PDF reports.
- **AI Assistant, n8n Automation & Reports:** `tests/test_phase10_ai_automation_reports.py`
  - Secret redaction, prompt-injection detection, rule-based fallback, conversation clearing, 6 n8n templates, HMAC-SHA256 webhook callback verification, idempotency deduplication, failure logging, PDF (`%PDF`) & CSV generation across all 7 report types, preview JSON, signed downloads, and cross-org isolation.
- **Phase 11 Full E2E & Security Hardening:** `tests/test_phase11_security_e2e.py`
  - Complete lifecycle: synthetic log ingestion -> correlation alert -> auto-incident -> evidence upload -> path traversal check -> SHA-256 verification -> incident resolution -> PDF generation -> signed download headers (`nosniff`, `no-store`) -> tampered token rejection -> cross-org isolation matrix across alerts, incidents, cases, evidence, events, and reports.
  - Defensive HTTP headers, disallowed CORS origin rejection, CSV formula injection neutralization, ReportLab XML/HTML escaping, and SSRF URL guards (`169.254.169.254`, `file://`, embedded credentials).

---

## 3. Running End-to-End Manually

1. Apply all SQL migrations (`001`–`014`) in order against Supabase PostgreSQL.
2. Start backend (`uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload`) and frontend (`npm run dev`).
3. Verify `/api/v1/health` and OpenAPI `/docs`.
4. Navigate `/demo` (or sign in with an Administrator account linked in `organization_members`).
5. Walk: **Events** (import synthetic logs) -> **Alerts** -> **Incidents** -> **Forensics / Evidence** (upload + verify SHA-256) -> **Incidents** (resolve) -> **Reports** (generate + preview + signed download).
