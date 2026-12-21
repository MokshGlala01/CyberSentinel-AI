# CyberSentinel AI — Known Limitations

**Last Updated:** 2026-12-21

---

## 1. Academic Prototype Scope & Operational Disclaimers

- **Forensic Admissibility:** Evidence SHA-256 digests and append-only chain-of-custody records provide tamper-evident auditability, but do **not** guarantee legal admissibility in court without accredited forensic procedures, hardware write-blockers, and formal custody sign-off.
- **Containment & Active Response:** All defensive incident playbooks default to **simulated mode** and require explicit human approval for any non-simulated proposal. The platform does not perform automated system deletion, stealth scanning, credential attacks, or autonomous host blocking.
- **Vulnerability Assessment Boundaries:** Active security checks are strictly limited to non-destructive HTTP security header and TLS checks against explicitly authorized RFC 1918 / loopback lab hosts. Public internet targets are blocked server-side.
- **Threat Intelligence & AI Providers:** External CTI feeds (`VirusTotal`, `AbuseIPDB`, `NVD`) and `Gemini` require valid server-side API keys and are subject to upstream free-tier rate limits. When unconfigured or rate-limited, providers return explicit unavailable notices or clearly labeled rule-based fallbacks rather than fabricated data.

## 2. Environment & Infrastructure Limitations

- **Live Supabase Organization Membership:** At Phase 11 sign-off, the configured Supabase database has `1` user profile, `0` organizations, and `0` `organization_members` rows. An administrator SQL assignment is required before creating live organization-scoped records outside Demo Mode.
- **In-Memory Rate Limiting:** `RateLimitMiddleware`, AI rate limiting, and automation dispatch limiting use in-process memory buckets (with bounded pruning in `RateLimitMiddleware`). Multi-worker or horizontally scaled deployments should adopt Redis-backed rate limiting.
- **Local Vault Fallback Storage:** When `SUPABASE_URL` / `SUPABASE_SECRET_KEY` are absent or point to unit-test hosts, evidence and reports store inside a local private vault directory (`.local_vault`) with CSPRNG ephemeral HMAC signing keys if JWT/secret env vars are absent (tokens invalidate on restart).
- **n8n Local Webhook Auth Mismatch:** The running local n8n instance (`:5678`) had HTTP Basic Auth enabled on the webhook node (`401 Basic realm="Webhook"`), whereas the generated templates authenticate via `X-CyberSentinel-Signature` HMAC-SHA256 inside the validation node. Switch Webhook Authentication to `None` in n8n (or configure Basic Auth headers) before live Step 10.10 delivery testing.
- **Python Dependency Vulnerability Audit:** `pip-audit` is not bundled in `backend/.venv`; schedule automated `pip-audit` checks inside CI.
- **ML Model Schema Compatibility:** UNSW-NB15-trained Random Forest and Isolation Forest models require 34 network-flow features. Raw Wazuh/Snort alert text logs lacking those fields are intentionally marked `Not Evaluated`.
- **Minor UI Polish:** Native `<select>` text slightly aligns high on Chromium filter bars, and the `768px` tablet header truncates `"AI Assistant"` to `"AI Assi..."`.
- **Deprecation Warnings:** Backend tests emit benign upstream Starlette/FastAPI `HTTP_422_UNPROCESSABLE_ENTITY` / `httpx` TestClient deprecation warnings and `pytest-asyncio` default loop scope notice.
