# CyberSentinel AI — Viva Preparation Guide (55 Questions & Answers)

Organized by domain for TY B.Tech project defense. Every answer cites actual implementation details and verified numbers from the repository.

---

## Section A — Project Overview & Architecture (Q1–Q7)

1. **Q: What problem does CyberSentinel AI solve?**  
   **A:** Organizations often rely on separate SIEM, IDS, vulnerability scanner, ML, and forensic storage tools with manual handoffs. CyberSentinel AI unifies normalized log ingestion, alert correlation, 6-stage incident response, tamper-evident forensics, reproducible ML scoring, CTI, AI guidance, SOAR templates, and PDF/CSV reporting in one zero-trust multi-tenant platform.

2. **Q: Why did you choose a monorepo structure?**  
   **A:** A monorepo keeps `frontend/`, `backend/`, `ml/`, `supabase/`, `automation/`, `security-lab/`, and `docs/` versioned together under one Git history, making schema migrations, API contracts, evaluation reports, and documentation stay synchronized across phases.

3. **Q: Why Next.js 16 (App Router) for the frontend?**  
   **A:** It provides file-based routing (34 built routes), React Server/Client component separation, Turbopack fast builds, native TypeScript support, middleware/proxy route protection, and clean Vercel deployment compatibility.

4. **Q: Why FastAPI instead of Django or Flask?**  
   **A:** FastAPI combines high performance (ASGI/Starlette), strict Pydantic v2 request/response validation, automatic OpenAPI/Swagger (`/docs`) generation, clean dependency injection (`Depends`) for auth/RBAC/DB sessions, and native Python compatibility with Scikit-learn and ReportLab.

5. **Q: What is the difference between Demo Mode and Live DB Mode?**  
   **A:** Demo Mode renders clearly labeled synthetic telemetry using RFC 5737 documentation IPs (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) so evaluators can explore safely offline. Live Mode reads/writes organization-scoped PostgreSQL rows authenticated by Supabase JWTs. They are strictly isolated (`ingest_source_type` = `live` | `imported` | `synthetic`).

6. **Q: How does the frontend communicate securely with the backend?**  
   **A:** Over REST JSON/multipart requests with `Authorization: Bearer <Supabase JWT>` and `X-Organization-Id` headers, restricted CORS origins/methods/headers, defensive security headers (`nosniff`, `DENY`, `COOP`, `Referrer-Policy`, production HSTS), and short-lived HMAC-signed URLs for private downloads.

7. **Q: Are Wazuh, Snort, and active scanning exposed to the public internet?**  
   **A:** No. Public deployment (Vercel + optional synthetic demo API) carries zero lab credentials. Wazuh (`:9200`/`:55000`), Snort, n8n (`127.0.0.1:5678`), private evidence, and allowlisted lab checks remain strictly inside an isolated private network.

---

## Section B — Authentication, Authorization & Multi-Tenancy (Q8–Q14)

8. **Q: How does authentication work end-to-end?**  
   **A:** Users sign in through Supabase Auth (`@supabase/ssr`), receiving a signed JWT. Every protected FastAPI request verifies the JWT signature (`HS256` secret or project JWKS `ES256`/`RS256`/`EdDSA`), `aud="authenticated"`, issuer URL, and expiration inside `backend/app/core/security.py`.

9. **Q: What are the three RBAC roles and their boundaries?**  
   **A:** `administrator` (full CRUD including users, org settings, integrations, scan approvals), `soc_analyst` (investigate alerts, manage incidents, upload evidence, generate reports, run ML/CTI lookups), and `viewer` (read permitted dashboards and signed reports only; denied writes with HTTP `403`).

10. **Q: How is privilege escalation prevented?**  
    **A:** Roles are never read from client JWT metadata or request payloads; `get_org_context()` looks up `(organization_id, user_id)` inside `organization_members` server-side. Administrators cannot demote themselves, and `handle_new_user()` creates only unprivileged profiles.

11. **Q: How is cross-organization data isolation enforced?**  
    **A:** Defense-in-depth at two layers: (1) every FastAPI query explicitly filters by `ctx.organization.id`, returning `404` or `403` on mismatched orgs and recording `CROSS_ORG_ACCESS_ATTEMPT` audit entries; (2) PostgreSQL Row Level Security (RLS) is enabled on **`33/33` tables**.

12. **Q: What bug occurred when pairing Supabase Cloud Auth with local PostgreSQL, and how did you fix it?**  
    **A:** Local `auth.users` was an empty 2-column stub (`id`, `email`) missing `raw_user_meta_data` needed by `handle_new_user()`, causing `profiles_id_fkey` `ForeignKeyViolation` (`500`). We added `raw_user_meta_data JSONB` to the local stub, synced the existing cloud user (`administrator` in `CyberSentinel Lab`), and updated `deps.py` to roll back on `IntegrityError` and return a clear `409 Conflict` instead of an opaque `500`.

13. **Q: Why can't `SUPABASE_SECRET_KEY` be placed in `frontend/.env.local`?**  
    **A:** Any `NEXT_PUBLIC_*` variable is bundled into client-side JavaScript readable by every browser user, and the secret/service-role key bypasses PostgreSQL RLS. Only `NEXT_PUBLIC_SUPABASE_URL` and `NEXT_PUBLIC_SUPABASE_PUBLISHABLE_KEY` are exposed to browsers.

14. **Q: How are `/auth/callback` open-redirect attacks prevented?**  
    **A:** `sanitizeRedirectPath()` in `frontend/src/app/auth/callback/route.ts` rejects any `next` parameter that does not start with a single `/` (blocking `//evil.com` and external schemes), defaulting safely to `/dashboard`.

---

## Section C — Database Design & PostgreSQL Internals (Q15–Q20)

15. **Q: How many tables and migrations exist in the database?**  
    **A:** **33 tables** across **14 ordered SQL migrations** (`001_initial_schema.sql` through `014_performance_indexes.sql`), with **`33/33` RLS enabled** and **`42` `idx_*` indexes**.

16. **Q: What caused the PostgreSQL `INET` `DatatypeMismatch` bug and why didn't Pytest catch it?**  
    **A:** SQLAlchemy declared 4 IP columns (`assets.ip_address`, `security_events.source_ip`, `security_events.destination_ip`, `audit_logs.ip_address`) as `String(64)` (`::VARCHAR`), while PostgreSQL enforces strict `INET`. SQLite's dynamic typing accepted strings silently. We fixed it with `PgInetAsString(TypeDecorator[str])` (native `INET` on PG, `String(64)` on SQLite, plain `str` results) plus `_normalize_ip()` in `audit_service.py`.

17. **Q: Why did `PgInetAsString.process_result_value` convert results back to `str`?**  
    **A:** `psycopg` v3 deserializes PostgreSQL `INET` values into `ipaddress.IPv4Address`/`IPv6Address` objects, which would trigger Pydantic v2 `ResponseValidationError` on schemas typed as `str`. Coercing to `str` keeps ORM outputs consistent across PostgreSQL and SQLite.

18. **Q: How are `audit_logs` and `chain_of_custody` made immutable?**  
    **A:** PostgreSQL `BEFORE UPDATE OR DELETE` triggers (`trg_audit_logs_immutable`, `trg_chain_of_custody_immutable`) raise an exception, making those tables append-only at the database engine level.

19. **Q: What performance optimizations were added in Phase 11?**  
    **A:** Migration `014_performance_indexes.sql` added 5 composite indexes (`report_records`, `vulnerability_findings`, `scan_jobs`, `alerts`, `incidents` keyed by `(organization_id, mode/filter, timestamp)`), bringing total `idx_*` indexes to `42`. Pagination and lazy-loading of the 3D globe also reduce payload/render cost.

20. **Q: How do you handle `UUID` keys across PostgreSQL and SQLite tests?**  
    **A:** SQLAlchemy 2.0's generic `Uuid(as_uuid=True)` maps to native `UUID` on PostgreSQL and `CHAR(32)` on SQLite, preserving `uuid.UUID` Python instances everywhere.

---

## Section D — SIEM Monitoring, Correlation & Incident Response (Q21–Q28)

21. **Q: Which log formats does the SIEM ingestion engine support?**  
    **A:** Six adapters plus synthetic seeding: `JSON`, `CSV`, `Windows Event XML`, `Linux auth` logs, `Wazuh` JSON alerts, and `Snort` JSON / fast-alert (`gid:sid:rev`) logs.

22. **Q: How are duplicate security events prevented during re-import?**  
    **A:** Every normalized event computes a deterministic SHA-256 `dedup_hash` over key fields (source, timestamp, host, IPs, rule ID, description). Duplicate hashes are skipped and counted instead of inserted twice.

23. **Q: How does CSV export neutralize spreadsheet formula injection (CSV Injection)?**  
    **A:** `_sanitize_csv_cell()` prefixes values starting with `=`, `+`, `-`, `@`, `\t`, or `\r` with a single quote (`'`) so Excel/LibreOffice cannot execute injected formulas.

24. **Q: What correlation rule types are supported?**  
    **A:** Multiple failed authentications (`failed_auth`), repeated events from the same source (`repeated_source`), unexpected file integrity changes (`file_integrity`), repeated high-severity sensor alerts (`high_severity_sensor`), and suspicious activity across registered endpoints (`endpoint_suspicious`), each supporting configurable thresholds, sliding time windows, severity, enabled toggle, cooldowns, and rule versioning.

25. **Q: What is the purpose of correlation cooldown periods?**  
    **A:** Cooldowns suppress alert storms by preventing the same rule and entity from generating hundreds of duplicate alerts inside a short burst window.

26. **Q: Describe the exact 6-stage Incident Response lifecycle.**  
    **A:** `New -> Triaged -> Investigating -> Containment Proposed -> Resolved -> Closed`, tracked with timeline entries, linked alerts, investigation notes, evidence references, and post-incident review (PIR).

27. **Q: Why do containment playbooks default to simulated mode?**  
    **A:** In an academic prototype, autonomous blocking, host isolation, or file deletion carries high risk of accidental disruption. Defaulting all 4 playbooks (`suspicious auth`, `FIM`, `phishing`, `unusual network`) to simulated execution with explicit human approval gates demonstrates safe SOAR governance.

28. **Q: What happens when a false positive is identified?**  
    **A:** Analysts can mark alerts as `false_positive` with justification notes; this status is preserved in audit history without deleting underlying raw security events.

---

## Section E — Digital Forensics & Evidence Management (Q29–Q34)

29. **Q: How is uploaded forensic evidence secured against malicious uploads and path traversal?**  
    **A:** Strict extension/MIME allowlisting, executable/script blocking, 25 MB size limits, rejection of `..`/slash path traversal filenames, storage under randomized UUID keys inside a private bucket (`.local_vault` fallback locally), and never executing uploaded files.

30. **Q: How does the SHA-256 chain of custody detect tampering?**  
    **A:** Each custody record hashes its payload concatenated with `previous_hash` (starting from a genesis digest) to produce `current_hash`. Verification recomputes both the stored file's SHA-256 hash against the recorded digest **and** walks the entire custody link sequence to flag any broken link or altered byte.

31. **Q: Why do you say "tamper-evident" instead of "legally admissible"?**  
    **A:** Legal admissibility requires accredited procedures, hardware write-blockers, external trusted timestamping (e.g., RFC 3161), and formal organizational custody sign-off. An academic software hash chain detects tampering inside the DB/vault but cannot guarantee courtroom admissibility by itself.

32. **Q: Are forensic evidence files ever sent to Gemini or VirusTotal automatically?**  
    **A:** No. Evidence files remain strictly inside private storage; only hash lookups requested explicitly by an operator (never raw file uploads) can query CTI providers.

33. **Q: How do expiring signed downloads work?**  
    **A:** Downloading evidence or reports issues a short-lived HMAC-signed token (default `300s` TTL via `SIGNED_URL_TTL_SECONDS`). Tampered or expired tokens return `403`, and responses include `X-Content-Type-Options: nosniff` and `Cache-Control: no-store`.

34. **Q: How did you prevent XSS/XML injection inside ReportLab PDFs?**  
    **A:** All user-supplied or log-derived text passed into ReportLab `Paragraph()` is escaped with `html.escape` (`_pdf_safe`), neutralizing malformed tags or XML injection payloads.

---

## Section F — Wazuh, Snort, CTI & Vulnerability Assessment (Q35–Q40)

35. **Q: How does the Wazuh connector verify TLS certificates?**  
    **A:** `verify=False` is prohibited. Connections validate against the system CA bundle or a trusted custom CA path provided via `WAZUH_CA_CERT`.

36. **Q: What happens when live Wazuh or Snort sensors are offline?**  
    **A:** Connectors report clear connection/offline status without fabricating alerts, and analysts can safely import offline sample files from `security-lab/sample-logs/` through the exact same normalization & deduplication pipeline.

37. **Q: How are XXE (XML External Entity) attacks blocked during Nmap XML import?**  
    **A:** The parser rejects XML payloads containing `<!DOCTYPE` or `<!ENTITY` declarations before parsing, returning HTTP `400`.

38. **Q: What prevents unauthorized scanning of public websites?**  
    **A:** Asset ownership and authorization confirmation are enforced server-side, scan requests require Administrator approval, and active checks are strictly read-only HTTP security-header and TLS inspections restricted to RFC 1918 / loopback / allowlisted lab hosts—public targets are blocked.

39. **Q: How are Threat Intelligence API rate limits handled?**  
    **A:** Server-side adapters (`VirusTotal`, `AbuseIPDB`, `NVD CVE v2.0`) cache results for 15 minutes (`TTL`) in PostgreSQL (`threat_intel_lookups`), handle HTTP `429` gracefully without fabricating scores, and report missing API keys explicitly.

40. **Q: Why is MITRE ATT&CK useful in this platform?**  
    **A:** Mapping alerts and events to standardized technique IDs (e.g., `T1110.001` SSH Brute Force, `T1190` Exploit Public-Facing App, `T1059.001` PowerShell) gives analysts consistent vocabulary linking detections, playbooks, CTI, and reports.

---

## Section G — Machine Learning & AI Assistant (Q41–Q47)

41. **Q: Why did you remove `82,984` duplicate rows from UNSW-NB15 training data?**  
    **A:** Duplicates inflate apparent training/validation performance and cause trees to overfit memorized flows. Removing them left `92,357` unique training rows (`48,894` Normal, `43,463` Attack), keeping evaluation honest on the `82,332` held-out test rows.

42. **Q: How did you prevent data leakage in the ML pipeline?**  
    **A:** Categorical encoders, scalers, and feature transformers are wrapped inside Scikit-learn pipelines and `.fit()` **exclusively** on the training partition (`seed=42`). The test set is touched only once during evaluation.

43. **Q: Quote the exact evaluation metrics of both models.**  
    **A:** On `82,332` UNSW-NB15 test rows: **Random Forest** (`v1.0.0`, `7.08s`) achieved `85.50%` accuracy, `80.18%` precision, `97.84%` recall, `88.14%` F1, `0.9779` ROC-AUC, and `29.63%` FPR (`TN=26,036`, `FP=10,964`, `FN=977`, `TP=44,355`). **Isolation Forest** (`v1.0.0`, `1.59s`, normal baseline only) achieved `73.13%` accuracy, `78.46%` precision, `70.58%` recall, `74.31%` F1, `0.7863` ROC-AUC, and `23.74%` FPR (`TN=28,217`, `FP=8,783`, `FN=13,338`, `TP=31,994`).

44. **Q: Why is Random Forest's False Positive Rate (`29.63%`) important to discuss?**  
    **A:** High recall (`97.84%`) catches nearly all attacks (only `977` missed), but `10,964` benign flows were flagged as attacks. That trade-off makes it unsafe for autonomous blocking and justifies using ML probabilities strictly as *triage assistance* alongside SIEM correlation rules.

45. **Q: What were the top Random Forest features and why?**  
    **A:** `ackdat` (`13.47%`), `tcprtt` (`11.56%`), `synack` (`10.37%`), `dload` (`6.84%`), and `rate` (`5.44%`). TCP handshake timing and throughput strongly differentiate attack patterns in UNSW-NB15, though modern encrypted enterprise traffic may exhibit domain shift.

46. **Q: Why are raw Wazuh/Snort alert texts marked `Not Evaluated` by `/api/v1/ml/*`?**  
    **A:** Both models require the exact 34 UNSW-NB15 network-flow features (`dur`, `spkts`, `dpkts`, `sbytes`, `dbytes`, `sinpkt`, etc.). Feeding text alerts with missing or fabricated defaults would produce meaningless predictions.

47. **Q: How does the Gemini AI Assistant defend against prompt injection and data leakage?**  
    **A:** Before any external call, credentials, API keys, tokens, and emails are redacted. Logs and evidence excerpts are fenced explicitly as *untrusted data* rather than instructions. The assistant has zero command-execution rights, labels outputs as AI-generated, renders Markdown via XSS-safe React (`safe-markdown.tsx`), and provides a deterministic rule-based fallback when `GEMINI_API_KEY` is absent or unavailable.

---

## Section H — Automation, Testing, Deployment & Ethics (Q48–Q55)

48. **Q: How does n8n webhook authentication and idempotency work?**  
    **A:** Outbound webhooks include an `X-CyberSentinel-Signature` HMAC-SHA256 digest and an `X-CyberSentinel-Idempotency-Key` header. Inbound status callbacks verify the HMAC signature fail-closed, ignore duplicate idempotency keys, log retries/failures, and guard against SSRF (`169.254.0.0/16`, `file://`, embedded credentials).

49. **Q: Why did the live local n8n test return `401 Unauthorized`?**  
    **A:** The user's local n8n Webhook node had HTTP Basic Auth enabled on top of the endpoint, whereas the templates verify `X-CyberSentinel-Signature` HMAC inside the workflow node. Toggling Webhook Authentication to `None` (or sending matching Basic Auth headers) enables live Step 10.10 delivery.

50. **Q: How did you resolve the Starlette/FastAPI deprecation warnings in Pytest?**  
    **A:** We replaced `status.HTTP_422_UNPROCESSABLE_ENTITY` with `status.HTTP_422_UNPROCESSABLE_CONTENT` in `backend/app/core/exceptions.py`, recorded `httpx2>=2.18.0,<3.0.0` in `backend/requirements.txt` and `requirements.lock` (while preserving `httpx` for runtime integrations), and documented the remaining `pytest-asyncio` `asyncio_default_fixture_loop_scope` startup warning without suppressing it.

51. **Q: Why do you use both Vitest and Playwright?**  
    **A:** Vitest (`jsdom` + React Testing Library) runs fast isolated unit/component tests (`6` files, `21` tests in `~14s`), while Playwright runs real Chromium browser E2E checks (`e2e/*.spec.ts`). `vitest.config.ts` explicitly excludes `e2e/**` so the two runners never conflict.

52. **Q: Summarize the responsive QA defects found and fixed in Step 11.7.**  
    **A:** Across `1280×800`, `768×1024`, and `390×844`: fixed `Create Incident Case` horizontal clipping on `390px` mobile, fixed Global Search `X` close button overlapping `ESC`/placeholder, fixed `768px` tablet header `<h1>` truncation, and converted `/dashboard/events` filter bar to a 2-column tablet grid to stop 2-line select wrapping.

53. **Q: What security checks were run across the codebase and Git history?**  
    **A:** AST endpoint auth audit (`103/107` handlers enforce auth; 4 intended exceptions), SQLi/command-injection/XSS regex scans (`0` hits), `33/33` RLS check, `npm audit` (`0` vulnerabilities), live security header probes, and Git history secret scans (`0` leaked real keys or committed `.env` files).

54. **Q: How is the production Docker setup hardened?**  
    **A:** Multi-stage non-root `frontend/Dockerfile`, non-root `backend/Dockerfile` (`python:3.12-slim`, no `--reload`, healthchecks, `--no-server-header`), `.dockerignore` excluding secrets/caches, `127.0.0.1` port bindings in `docker-compose.yml`, rotated `json-file` logs, read-only ML model mounts, and `n8n` isolated inside the `private-lab` profile.

55. **Q: What would you build next if given 3 more months?**  
    **A:** Redis-backed distributed rate limiting + async background workers, retraining on modern encrypted traffic flows with FPR threshold calibration, RFC 3161 trusted timestamping for chain-of-custody, automated CI/CD (`pip-audit`, Trivy, Playwright CI), and a verified multi-region HTTPS deployment.
