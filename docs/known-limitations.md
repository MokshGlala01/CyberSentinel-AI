# CyberSentinel AI — Known Limitations

**Last Updated:** 2026-12-22

---

## 1. Academic Prototype Scope & Operational Disclaimers

- **Forensic Admissibility:** Evidence SHA-256 digests and append-only chain-of-custody records provide tamper-evident auditability, but do **not** guarantee legal admissibility in court without accredited forensic procedures, hardware write-blockers, and formal custody sign-off.
- **Containment & Active Response:** All defensive incident playbooks default to **simulated mode** and require explicit human approval for any non-simulated proposal. The platform does not perform automated system deletion, stealth scanning, credential attacks, or autonomous host blocking.
- **Vulnerability Assessment Boundaries:** Active security checks are strictly limited to non-destructive HTTP security header and TLS checks against explicitly authorized RFC 1918 / loopback lab hosts. Public internet targets are blocked server-side.
- **Threat Intelligence & AI Providers:** External CTI feeds (`VirusTotal`, `AbuseIPDB`, `NVD`) and `Gemini` require valid server-side API keys and are subject to upstream free-tier rate limits. When unconfigured or rate-limited, providers return explicit unavailable notices or clearly labeled rule-based fallbacks rather than fabricated data.

## 2. Environment & Infrastructure Limitations

- **Hybrid Auth/DB Sync for Additional Users:** While the current account (`mokshgala.ijs009@gmail.com`) is synced into local PostgreSQL (`auth.users`: `1`, `profiles`: `1`, `organizations`: `1`, `organization_members`: `1` as `administrator`), any *additional* Supabase Cloud Auth users created while `DATABASE_URL` points to local PostgreSQL (`localhost:5432/cybersentinel`) must either be synced into local `auth.users` (or switch `DATABASE_URL` to Supabase Cloud PostgreSQL). Otherwise `get_or_sync_profile()` returns `409 Conflict`.
- **In-Memory Rate Limiting:** `RateLimitMiddleware`, AI rate limiting, and automation dispatch limiting use in-process memory buckets (with bounded pruning in `RateLimitMiddleware`). Multi-worker or horizontally scaled deployments should adopt Redis-backed rate limiting.
- **Local Vault Fallback Storage:** When `SUPABASE_URL` / `SUPABASE_SECRET_KEY` are absent or point to unit-test hosts, evidence and reports store inside a local private vault directory (`.local_vault`) with CSPRNG ephemeral HMAC signing keys if JWT/secret env vars are absent (tokens invalidate on restart).
- **n8n Local Webhook Auth Mismatch:** Live probe on `POST http://localhost:5678/webhook/cybersentinel/critical-alert` returned `401 Unauthorized` (HTTP Basic Auth is enabled on the n8n Webhook node), whereas generated templates authenticate via `X-CyberSentinel-Signature` HMAC-SHA256 inside the validation node. Switch Webhook Authentication to `None` in n8n (or configure matching Basic Auth headers) before live Step 10.10 delivery testing.
- **Python Dependency Vulnerability Audit:** `pip-audit` is not bundled in `backend/.venv`; schedule automated `pip-audit` checks inside CI.
- **ML Model Schema Compatibility:** UNSW-NB15-trained Random Forest and Isolation Forest models require 34 network-flow features. Raw Wazuh/Snort alert text logs lacking those fields are intentionally marked `Not Evaluated`.
- **Local Shell Proxy & Playwright `webServer`:** In environments with `http_proxy`/`https_proxy` set, Playwright's `reuseExistingServer` probe can misreport port `3000` as occupied; clear proxy variables or set `NO_PROXY=localhost,127.0.0.1` when running `npx playwright test` without a pre-started dev server.
- **Minor UI Polish:** Native Chromium/Windows `<select>` text inside `36px`-tall selects renders slightly top-aligned, Next.js dev mode badge (`N`) can overlap scrolled modal corners on `390px` mobile (absent in production builds), and Recharts auto-skips intermediate x-axis labels in `Events by Log Source` on `390px` mobile.
- **Third-Party Startup Warnings (Not Suppressed):** `pytest-asyncio 1.5.0` emits `PytestDeprecationWarning: The configuration option "asyncio_default_fixture_loop_scope" is unset.` during plugin startup (no backend tests use async fixtures). Starlette `HTTP_422_UNPROCESSABLE_ENTITY` and `httpx2` warnings are resolved (`0` Pytest summary warnings). ML unit tests emit expected `sklearn` constant-feature divide-by-zero notices on tiny synthetic fixtures.
