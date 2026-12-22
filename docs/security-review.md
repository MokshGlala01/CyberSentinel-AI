# CyberSentinel AI — Security Review

**Review Date:** 2026-12-22  
**Reviewer Scope:** Full codebase audit (`backend/`, `frontend/`, `supabase/migrations/`, `automation/`) covering OWASP Top 10, API security, multi-tenant isolation, file handling, SSRF, XSS, and credential hygiene.

---

## 1. Automated Static & Structural Checks

| Check | Result | Evidence |
| :--- | :--- | :--- |
| SQL Injection (`text()`, `exec_driver_sql`) | **Pass** | Zero raw f-string SQL; only parameterized ORM queries and a single static `SELECT 1` probe in `backend/app/db/session.py`. |
| Command Injection (`subprocess`, `os.system`, `eval`, `exec`, `pickle`, `yaml.load`, `shell=True`) | **Pass** | 0 matches across `backend/app/`. |
| Frontend XSS & Secret Exposure (`dangerouslySetInnerHTML`, `innerHTML`, `eval`, secret env names) | **Pass** | 0 matches across `frontend/src/`. AI Assistant uses XSS-safe React rendering (`safe-markdown.tsx`). |
| Supabase Row Level Security (RLS) | **Pass** | `33 / 33` tables in `supabase/migrations/` have `ENABLE ROW LEVEL SECURITY` (`missing_rls: []`). |
| Private Storage Buckets | **Pass** | `evidence` and `reports` buckets are private (`public = FALSE`) with tenant-prefixed RLS policies and short-lived signed download URLs. |
| FastAPI Endpoint Auth Coverage (AST Audit) | **Pass** | `103 / 107` route handlers enforce `get_org_context`, `require_roles`, or `get_current_claims`. The 4 exceptions are intended: `/health`, HMAC-verified `/automation/webhook/callback`, and token-verified `/assessment/reports/{id}/download` + `/reports/{id}/download`. |
| Dependency Audit (`npm audit --audit-level=moderate`) | **Pass** | `found 0 vulnerabilities` across frontend dependencies. |
| Unused Frontend Dependencies Check | **Pass** | All checked runtime packages (`react-hook-form`, `@hookform/resolvers`, `zod`, `motion`, `three`, `recharts`, `next-themes`, `sonner`, `radix-ui`, `clsx`, `tailwind-merge`, `class-variance-authority`) are actively imported. |

---

## 2. Issues Found & Fixed During Phase 11

| ID | Severity | Finding | Fix Applied |
| :--- | :--- | :--- | :--- |
| **S-01** | Medium | Missing defensive HTTP security headers on FastAPI and Next.js responses; `X-Powered-By` enabled in Next.js. | Added `SecurityHeadersMiddleware` in `backend/app/main.py` (`nosniff`, `DENY`, `strict-origin-when-cross-origin`, `Permissions-Policy`, `COOP`, production HSTS) and `headers()` + `poweredByHeader: false` in `frontend/next.config.ts`. Verified live on both `:8000` and `:3000`. |
| **S-02** | Medium | Overly permissive CORS (`allow_methods=["*"]`, `allow_headers=["*"]`) in FastAPI. | Restricted `CORSMiddleware` to explicit HTTP methods (`GET, POST, PUT, PATCH, DELETE, OPTIONS`) and explicit request headers (`Authorization`, `Content-Type`, `Accept`, `X-Organization-Id`, `X-CyberSentinel-*`). |
| **S-03** | Medium | `RateLimitMiddleware` trusted leftmost `X-Forwarded-For` unconditionally and did not prune stale client buckets. | Disabled proxy header trust by default (`TRUST_PROXY_HEADERS=False`) and added automatic stale-bucket pruning when tracked keys exceed `4096`. |
| **S-04** | Medium | `N8N_WEBHOOK_BASE_URL` lacked explicit scheme/credential/link-local metadata validation. | Added URL scheme (`http`/`https`), embedded-credential, and link-local/multicast (`169.254.0.0/16`) SSRF blocking in `backend/app/services/automation_service.py` plus `trust_env=False` for local n8n calls. |
| **S-05** | Low/Medium | Hardcoded static fallback literal for ephemeral HMAC download token signing when Supabase secret/JWT env vars are unset. | Replaced literal with CSPRNG per-process `secrets.token_bytes(32)` in `backend/app/services/evidence_storage.py`. |
| **S-06** | Medium | ReportLab `Paragraph()` interpolated raw strings without XML escaping, and Phase 10 CSV exports lacked formula neutralization. | Added `html.escape` (`_pdf_safe`) for ReportLab paragraphs and `_sanitize_csv_cell` formula prefixing (`'`), verified by unit test. |
| **S-07** | Low | Signed PDF/CSV download responses omitted `X-Content-Type-Options: nosniff` and `Cache-Control: no-store`. | Added both headers to `/api/v1/reports/{id}/download` and `/api/v1/assessment/reports/{id}/download`. |
| **BUG-01** | High (Functional) | `report_center_service.py` and `ai_assistant_service.py` referenced nonexistent `Incident.incident_code` (actual column: `Incident.case_number`), and `report_center_service.py` sliced nullable `EvidenceFile.sha256_hash` directly. | Replaced with `Incident.case_number` and null-safe `ev.original_filename or ev.file_name` / `(ev.sha256_hash or 'pending')[:16]`. Caught by Phase 11 E2E test and fixed before sign-off. |
| **BUG-02** | High (Functional / PG) | Hybrid Supabase Cloud Auth + local PostgreSQL (`localhost:5432/cybersentinel`) failed `profiles_id_fkey` (`500 A database operation failed.`) because local `auth.users` lacked the cloud user and `raw_user_meta_data` column required by `handle_new_user()`. | Added `raw_user_meta_data JSONB` to local stub `auth.users`, synced existing cloud user (`administrator` in `CyberSentinel Lab`), and updated `deps.py` to roll back on `IntegrityError` and return explicit `409 Conflict` instead of opaque `500`. |
| **BUG-03** | High (Functional / PG) | SQLAlchemy mapped 4 PostgreSQL `INET` columns (`assets.ip_address`, `security_events.source_ip`, `security_events.destination_ip`, `audit_logs.ip_address`) as `String(64)`, causing `DatatypeMismatch` (`500`) on PostgreSQL writes (masked by SQLite). | Added `PgInetAsString(TypeDecorator[str])` in `backend/app/models/soc.py` (native PG `INET`, SQLite `String(64)`, string result coercion) and `_normalize_ip()` in `backend/app/services/audit_service.py`. Verified on live PostgreSQL. |
| **A11Y-01** | Low | Mobile top-bar Search SOC icon button lacked an `aria-label` when text collapsed below `md`. | Added `aria-label="Open SOC search and command palette"` in `frontend/src/components/dashboard/dashboard-header.tsx`. |
| **UI-01** | Medium / High (Mobile) | Step 11.7 found `Create Incident Case` clipping horizontally on `390px` mobile, Global Search `X` overlapping `ESC`/placeholder, tablet `768px` header `<h1>` truncation, and events filter `<select>` wrapping to 2 lines at `768px`. | Fixed in `incidents/page.tsx`, `command-palette.tsx`, `dashboard-header.tsx`, `events/page.tsx`, and `globals.css`; re-verified in Chromium across `1280x800`, `768x1024`, and `390x844`. |

---

## 3. Multi-Tenant & Access Control Verification

Verified via automated Pytest (`test_auth_rbac.py`, `test_phase6_forensics.py`, `test_phase9_cti_vuln.py`, `test_phase10_ai_automation_reports.py`, `test_phase11_security_e2e.py`):

- Unauthenticated callers receive `401`.
- Cross-organization callers (Org B Admin accessing Org A resources) receive `404` or `0` scoped rows across **events**, **alerts**, **incidents**, **forensic cases**, **evidence**, **CTI IOCs**, **AI messages**, and **reports**.
- Viewers are denied write actions (`403`) across storage uploads, asset creation, report generation, and workflow toggling.
- Path traversal filenames (`../../etc/passwd`) and XXE XML payloads (`<!DOCTYPE`/`<!ENTITY`) are rejected (`400`).
- Invalid/tampered signed download tokens and HMAC webhook callbacks fail closed (`403`/`401`).

---

## 4. Residual Risks & Operational Recommendations

- Rotate any API keys (`GEMINI_API_KEY`, `VIRUSTOTAL_API_KEY`, `ABUSEIPDB_API_KEY`, `NVD_API_KEY`) that were ever visible in screenshots or shared channels, and replace the local dev `N8N_WEBHOOK_SECRET` before any non-local deployment.
- Python vulnerability scanner (`pip-audit`) is not installed in the offline backend virtual environment; add `pip-audit` in CI with network access to audit Python transitive packages continuously.
- In-memory sliding-window rate limiting resets on process restart and does not coordinate across multiple workers; use Redis-backed rate limiting for multi-replica production deployments.
