# CyberSentinel AI: An Intelligent Cybersecurity Threat Detection, Incident Response and Digital Forensics Framework

**Third Year Bachelor of Technology (TY B.Tech) Capstone Project Report**  
**Version:** `v1.0.0` · **Date:** December 22, 2026  
**Tagline:** *Detect. Investigate. Respond. Protect.*

---

## 1. Title Page

| Field | Details |
| :--- | :--- |
| **Project Title** | CyberSentinel AI: An Intelligent Cybersecurity Threat Detection, Incident Response and Digital Forensics Framework |
| **Degree / Year** | Third Year B.Tech (TY B.Tech) — Computer Engineering / Cybersecurity |
| **Academic Year** | 2026–2027 *(update per institution)* |
| **Submitted By** | Moksh Gala *(add team member names & roll numbers)* |
| **Project Guide** | `[Guide Name & Designation]` |
| **Department** | Department of Computer Engineering / Information Technology |
| **Institution** | `[College / University Name & Logo]` |
| **Repository Version** | `v1.0.0` (Phases 1–12) |

---

## 2. Certificate Page Template

> **CERTIFICATE**
>
> This is to certify that the project entitled **"CyberSentinel AI: An Intelligent Cybersecurity Threat Detection, Incident Response and Digital Forensics Framework"** submitted by **`[Student Name(s) / Roll Number(s)]`** in partial fulfillment of the requirements for the award of the degree of **Third Year Bachelor of Technology (TY B.Tech)** in **`[Branch Name]`** is a bona fide record of work carried out under my supervision and guidance during the academic year **2026–2027**.
>
> | Signature | Signature | Signature |
> | :---: | :---: | :---: |
> | **Project Guide** | **Head of Department** | **External Examiner** |
> | `[Name]` | `[Name]` | `[Name]` |
> | Date: `____/____/2026` | Date: `____/____/2026` | Date: `____/____/2026` |

---

## 3. Acknowledgement

I express my sincere gratitude to my project guide, **`[Guide Name]`**, and the Head of the Department, **`[HOD Name]`**, for their continuous technical feedback, ethical guidance, and encouragement throughout the design and implementation of **CyberSentinel AI**. I thank the open-source cybersecurity and software engineering communities behind Next.js, FastAPI, Supabase, Scikit-learn, Wazuh, Snort, ReportLab, and n8n, as well as the researchers of the UNSW-NB15 benchmark dataset whose public work made reproducible evaluation possible. Finally, I thank my peers and family for their patience and support during testing and documentation.

---

## 4. Abstract

Modern organizations rely on fragmented security tools—host-based intrusion detection systems (HIDS), network intrusion detection systems (NIDS), vulnerability scanners, ad-hoc forensic folders, and manual spreadsheets—which slows triage, obscures attack narratives, and weakens evidence integrity. **CyberSentinel AI** is a unified, multi-tenant, academic Security Operations Center (SOC) and Digital Forensics web platform implemented as a modular monorepo combining a **Next.js 16** frontend, a **FastAPI** backend, **PostgreSQL/Supabase** Row Level Security (RLS) across **33 tables**, **Scikit-learn** network intrusion models trained on **UNSW-NB15**, **Wazuh/Snort** connectors, cyber threat intelligence adapters, authorized vulnerability report ingestion, a guarded **Gemini** AI assistant with rule-based fallback, **n8n** SOAR webhook templates, and **ReportLab** PDF/CSV reporting.

On the held-out UNSW-NB15 test partition (`82,332` rows), the leak-free **Random Forest** classifier achieved **85.50% accuracy**, **80.18% precision**, **97.84% recall**, **88.14% F1-score**, and **0.9779 ROC-AUC** (`7.08s` training), while the unsupervised **Isolation Forest** anomaly detector trained strictly on normal traffic achieved **73.13% accuracy**, **78.46% precision**, **70.58% recall**, **74.31% F1-score**, and **0.7863 ROC-AUC** (`1.59s` training). Security validation confirmed `33/33` RLS-protected tables, `42` `idx_*` database indexes, defensive HTTP headers, strict CORS, SSRF/XXE/CSV-formula protections, and zero-secret Git history. Automated verification passed **27 backend Pytest**, **5 ML Pytest**, **21 Vitest**, **2 Playwright Chromium** specs, and a **34/34-route** Next.js production build. Containment playbooks default to simulated execution requiring human approval, and forensic SHA-256 hash chaining is explicitly scoped as *tamper-evident* rather than court-admissible.

---

## 5. Introduction

The expansion of cloud services, remote endpoints, and automated scanning tools has increased both the volume and heterogeneity of security telemetry. A single intrusion attempt commonly leaves artifacts across SSH authentication logs, file-integrity monitors, firewall drops, IDS packet signatures, and web vulnerability scans. Without a centralized platform linking detection, incident response, machine learning triage, and forensic preservation, analysts experience alert fatigue and broken chains of custody.

CyberSentinel AI demonstrates how enterprise SOC architecture principles—centralized normalization, rule-based correlation, zero-trust multi-tenant RBAC, explainable ML evaluation, cryptographic evidence integrity, and human-in-the-loop automation—can be integrated cleanly inside a reproducible, ethical, academic prototype.

---

## 6. Problem Statement

Small-to-mid-sized security teams and academic cybersecurity labs lack an accessible, unified platform that:
1. Ingests heterogeneous security logs (`JSON`, `CSV`, `Windows Event XML`, `Linux auth`, `Wazuh`, `Snort`) into a single normalized schema while isolating synthetic demonstrations from live telemetry.
2. Correlates related events into deduplicated alerts and structured incident cases with safe, human-approved response playbooks.
3. Preserves digital forensic artifacts with tamper-evident cryptographic hashes, append-only custody logs, and standardized reports.
4. Integrates reproducible ML intrusion detection with honest schema guards so incompatible raw alert logs are never misclassified.
5. Enforces strict multi-tenant authorization, input validation, and credential boundaries across frontend, backend, database, and external integrations.

---

## 7. Existing System

Conventional setups typically combine standalone tools with manual handoffs:
- **Fragmented Dashboards:** Wazuh, Snort, Nmap, and OWASP ZAP each produce separate logs and alert formats without a unified incident case model.
- **Unstructured Forensics:** Analysts copy logs or captures onto local drives without automated SHA-256 hashing, randomized storage paths, or append-only custody chains.
- **Opaque ML Claims:** Many academic prototypes feed incompatible log fields into pre-trained models or report inflated metrics caused by train/test leakage or duplicate records.
- **Weak Role Isolation:** Single-account demos lack organization-level Row Level Security (RLS), audit trails, or explicit separation between synthetic demos and live monitoring.

---

## 8. Proposed System

CyberSentinel AI introduces a unified, modular, zero-trust architecture featuring:
- **Centralized Normalization & Dataset Isolation:** Every security event stores a SHA-256 `dedup_hash`, normalized fields, and explicit `ingest_source_type` (`live`, `imported`, `synthetic`).
- **Configurable Correlation & 6-Stage IR:** Sliding-window correlation rules generate deduplicated alerts feeding a `New -> Triaged -> Investigating -> Containment Proposed -> Resolved -> Closed` lifecycle with simulated-by-default playbooks.
- **Tamper-Evident Evidence Vault:** Private storage with randomized UUID keys, backend SHA-256 digests, recomputed integrity checks, append-only hash-chained `chain_of_custody`, and expiring signed downloads.
- **Leak-Free ML & Schema Compatibility Guards:** UNSW-NB15 models validate all 34 required network-flow features; incompatible host/IDS logs are explicitly marked `Not Evaluated`.
- **Safe Intelligence, AI & SOAR:** Optional server-side Threat Intel (TTL-cached), redacted/injection-guarded Gemini assistant with rule-based fallback, and HMAC-verified n8n workflow templates.

---

## 9. Project Objectives

1. Design and build a scalable monorepo combining Next.js 16, FastAPI, PostgreSQL/Supabase, and Scikit-learn.
2. Implement multi-format SIEM ingestion, deduplication, search/filtering, CSV export, and API-driven dashboards.
3. Build a rule-based alert correlation engine and 6-stage incident response workflow with simulated containment playbooks.
4. Engineer a digital forensics case manager with SHA-256 hashing, hash-chained custody logs, integrity verification, and ReportLab PDF reports.
5. Integrate Wazuh and Snort connectors (with TLS/CA verification and offline sample fallbacks) alongside Nmap XML and OWASP ZAP JSON imports.
6. Train, evaluate, and serve reproducible UNSW-NB15 Random Forest and Isolation Forest models without data leakage.
7. Incorporate threat intelligence enrichment, an AI SOC assistant, n8n workflow automation, and a 7-type PDF/CSV Report Center.
8. Validate security controls, multi-tenant isolation, responsive UI design, and automated test suites transparently.

---

## 10. Literature Review

1. **UNSW-NB15 Benchmark (Moustafa & Slay, 2015):** Created to address legacy limitations of KDD'99/NSL-KDD by capturing realistic normal network traffic alongside nine modern attack families (`Exploits`, `Fuzzers`, `Reconnaissance`, `DoS`, `Generic`, `Shellcode`, `Analysis`, `Backdoor`, `Worms`). CyberSentinel AI adopts its fixed train/test partitions and removes `82,984` duplicate training rows to prevent inflated generalization estimates.
2. **Random Forests (Breiman, 2001):** Ensemble bagging of decision trees that reduces variance and provides interpretable Gini feature importance (`ackdat`, `tcprtt`, `synack`, `dload`, `rate` dominate UNSW-NB15 classification).
3. **Isolation Forest (Liu, Ting & Zhou, 2008):** Tree-based unsupervised anomaly detection isolating outliers via random partitioning path lengths, suitable for training exclusively on benign baseline traffic without requiring labeled attack signatures.
4. **Incident Handling & Digital Forensics Standards (NIST SP 800-61 Rev. 2 & NIST SP 800-86):** Inform CyberSentinel AI's staged incident lifecycle, evidence preservation checklists, and separation between detection, containment approval, and post-incident review.
5. **Adversary Knowledge & Web Security (MITRE ATT&CK & OWASP Top 10):** Provide standardized technique taxonomy (`T1110.001`, `T1190`, `T1059.001`) and application-security review criteria (SQLi, XSS, SSRF, IDOR, broken access control).

---

## 11. Scope

### In Scope
- Multi-tenant SOC web application (25+ routes, responsive desktop/tablet/mobile, dark/light themes).
- REST API (`/api/v1/*`, 16 routers) with JWT auth, RBAC, rate limiting, explicit CORS, and security headers.
- Offline/demo operation via RFC 5737 synthetic telemetry clearly labeled across the UI.
- Authorized private-lab Wazuh/Snort connectors, Nmap XML / ZAP JSON imports, and read-only private HTTP/TLS checks.
- Tamper-evident academic forensic workflow and 7-type PDF/CSV report center.

### Out of Scope
- Autonomous destructive remediation, malware execution, credential attacks, stealth scanning, or scanning arbitrary public internet IPs.
- Legal certification of forensic admissibility in judicial proceedings.
- High-availability multi-region cloud production deployment (configs and guides are prepared; no cloud deployment was executed).

---

## 12. Hardware and Software Requirements

### Hardware (Development & Academic Lab)
- **Processor:** Multi-core x86_64 CPU (Intel i5 / Ryzen 5 or higher; 4+ cores recommended for Docker/VirtualBox lab).
- **RAM:** 8 GB minimum (16 GB recommended if running Ubuntu/Wazuh VirtualBox VM concurrently).
- **Storage:** 15 GB free SSD space (monorepo, `node_modules`, Python venvs, UNSW-NB15 dataset, optional VM).

### Software
- **OS:** Windows 10/11 (PowerShell 5.1+ / 7), Linux, or macOS.
- **Runtime:** Node.js `20+` (`v26.13.1` tested), Python `3.12+` (`3.14.10` tested locally; Docker uses `python:3.12-slim`), PostgreSQL `15+` or Supabase.
- **Optional Lab Tools:** Docker Desktop, VirtualBox, Ubuntu Server VM, Wazuh `4.x`, Snort IDS, n8n.

---

## 13. System Architecture

CyberSentinel AI uses a layered, loosely coupled monorepo architecture:
- **Presentation (`frontend/`):** Next.js `16.5.1` App Router, React `19`, TypeScript `5`, Tailwind CSS `4`, Shadcn UI, Recharts, Three.js globe.
- **API Orchestration (`backend/`):** FastAPI `0.166.0`, Starlette `1.10.0`, Pydantic v2, SQLAlchemy `2.0`, psycopg v3, ReportLab.
- **ML Pipeline (`ml/`):** Standalone reproducible preprocessing, training, evaluation, and Joblib artifacts mounted read-only in Docker.
- **Data & Security (`supabase/`):** 14 ordered SQL migrations (`001`–`014`), 33 RLS-enabled tables, immutable audit & custody triggers, and private storage buckets.
- **Lab & Automation (`security-lab/`, `automation/`):** Harmless sample logs, VirtualBox lab documentation, and 6 HMAC-verified n8n workflow templates.

Full editable Mermaid diagram: [docs/ACADEMIC_DIAGRAMS.md — Diagram 1](ACADEMIC_DIAGRAMS.md#1-system-architecture-diagram).

---

## 14. Methodology

Development followed an iterative **12-phase engineering lifecycle**, completing and verifying each phase before advancing:
- **Phases 1–2:** Monorepo scaffolding, FastAPI health probe, design system, and 25-route UI.
- **Phase 3:** Supabase PostgreSQL schema, RLS, private buckets, JWT verification, and RBAC.
- **Phases 4–5:** Multi-format SIEM ingestion, 220-event synthetic dataset, correlation rules, and 6-stage IR with simulated playbooks.
- **Phases 6–7:** Digital forensics cases, SHA-256 custody chaining, ReportLab PDFs, Wazuh/Snort adapters, and observed network topology.
- **Phases 8–9:** UNSW-NB15 ML pipelines, CTI adapters, asset authorization, Nmap XML / ZAP JSON imports.
- **Phase 10:** Guarded Gemini AI assistant, 6 n8n templates, and 7-type PDF/CSV Report Center.
- **Phases 11–12:** Security review, PostgreSQL `INET`/auth-sync bug fixes, composite indexes, Vitest/Playwright/responsive QA, Docker/Vercel preparation, and academic documentation.

---

## 15. Module Descriptions

1. **Authentication & Multi-Tenant RBAC (`auth`, `organizations`):** Supabase JWT verification (HS256/JWKS), `administrator` / `soc_analyst` / `viewer` permissions, anti-privilege-escalation checks, and organization header validation.
2. **SIEM Event Monitoring (`events`, `dashboard`):** Adapters for JSON, CSV, Windows Event XML, Linux auth, Wazuh, and Snort; SHA-256 deduplication; formula-safe CSV export; isolated `live`/`imported`/`synthetic` modes.
3. **Alert Correlation & Incident Response (`correlation`, `soc`):** Configurable thresholds, time windows, cooldowns, versioning, false-positive flagging, 6-stage incident lifecycle, notes, timeline, PIR, and 4 defensive playbooks.
4. **Digital Forensics & Evidence Vault (`forensics`, `storage`):** Incident-linked cases, strict extension filtering, path-traversal blocking, randomized UUID keys, backend SHA-256 digests, append-only custody hash chaining, tamper detection, and signed downloads.
5. **Wazuh & Snort Integrations (`integrations`):** TLS/CA-verified Wazuh Indexer/API connectors, agent sync, incremental `@timestamp` ingestion, Snort priority mapping, and offline sample fallbacks.
6. **ML Threat Detection (`ml`):** Random Forest & Isolation Forest pipelines, exact 34-feature schema checks, batch CSV inference, persistent predictions, and `Not Evaluated` handling.
7. **CTI & Vulnerability Assessment (`cti`, `assessment`):** VirusTotal, AbuseIPDB, NVD CVE v2.0, MITRE ATT&CK matrix, TTL caching, asset ownership/approval gates, XXE-safe Nmap XML / ZAP JSON imports, and private HTTP/TLS checks.
8. **AI Assistant, n8n SOAR & Reports (`ai_assistant`, `automation`, `reports`):** Secret redaction, prompt-injection defense, rule-based fallback, 6 HMAC-verified n8n workflows, idempotency/retries, and 7-type ReportLab PDF/CSV generation.

---

## 16. Database Design

PostgreSQL stores **33 organization-scoped tables** across migrations `001`–`014` (`supabase/migrations/`), enforcing UUID primary keys, foreign keys, `CHECK`/`UNIQUE` constraints, UTC timestamps, **`33/33` Row Level Security**, **`42` `idx_*` indexes** (including 5 composite Phase 11 indexes), and immutability triggers blocking `UPDATE`/`DELETE` on `audit_logs` and `chain_of_custody`.

Four columns use native PostgreSQL `INET` (`assets.ip_address`, `security_events.source_ip`, `security_events.destination_ip`, `audit_logs.ip_address`), mapped via `PgInetAsString(TypeDecorator[str])` so SQLAlchemy binds native `INET` on PostgreSQL, `String(64)` on SQLite tests, and always returns plain strings to Pydantic.

Complete ER diagram & data dictionary: [ACADEMIC_DIAGRAMS.md — Diagram 3](ACADEMIC_DIAGRAMS.md#3-entity-relationship-er-diagram-all-33-tables) and [DATABASE_SCHEMA.md](DATABASE_SCHEMA.md).

---

## 17. Implementation

Key engineering patterns implemented across the repository:
- **FastAPI Layered Pattern:** `api/v1/endpoints/` (HTTP boundary) -> `services/` (domain logic) -> `repositories/` (org-scoped queries) -> `models/` (SQLAlchemy 2.0 ORM) + `schemas/` (Pydantic v2).
- **Defensive Middleware Stack:** `SecurityHeadersMiddleware` (`nosniff`, `DENY`, `Referrer-Policy`, `Permissions-Policy`, `COOP`, production HSTS), `RateLimitMiddleware` (bounded key pruning, `TRUST_PROXY_HEADERS=False`), and explicit `CORSMiddleware` methods/headers.
- **Safe Output Encoding:** `html.escape` (`_pdf_safe`) in ReportLab paragraphs, formula-prefix neutralization (`'`) in CSV exports, and React-based XSS-safe Markdown rendering (`safe-markdown.tsx`) in the AI Assistant.
- **Deployment Hardening:** Non-root multi-stage `frontend/Dockerfile`, non-root `backend/Dockerfile`, `frontend/vercel.json`, and `docker-compose.yml` binding ports strictly to `127.0.0.1` with `n8n` isolated inside the `private-lab` profile.

---

## 18. Machine Learning Methodology

All figures below come directly from [ml/evaluation/model_evaluation_report.json](../ml/evaluation/model_evaluation_report.json) (generated `2026-12-17T13:19:39Z`, fixed seed `42`):

- **Dataset:** `UNSW-NB15` — initial training rows `175,341`; **`82,984` duplicates removed**, retaining **`92,357` unique training rows** (`48,894` Normal, `43,463` Attack across 9 families: Exploits `18,570`, Fuzzers `13,305`, Reconnaissance `5,238`, DoS `2,783`, Generic `1,590`, Shellcode `929`, Analysis `467`, Backdoor `464`, Worms `117`). Held-out test set: **`82,332` rows** (`37,000` Normal, `45,332` Attack), `0` missing cells.
- **Leakage Prevention:** Preprocessing (3 categorical features: `proto`, `service`, `state`; 31 numeric flow features) is fit strictly on the training split inside Scikit-learn pipelines serialized with Joblib.
- **Hyperparameters:**
  - **Random Forest:** `n_estimators=120`, `max_depth=None`, `min_samples_leaf=2`.
  - **Isolation Forest:** trained strictly on the Normal baseline subset; `n_estimators=150`, `contamination=0.1`, `max_samples=512`, anomaly threshold `0.4719`.

---

## 19. Testing and Evaluation

Executed on **2026-12-22** (Windows PowerShell 5.1, Python `3.14.10`, Node.js `v26.13.1`, Next.js `16.5.1`):

| Layer | Suite / Command | Actual Verified Result |
| :--- | :--- | :--- |
| Backend Deps & Lint | `pip check` · `ruff check .` | `No broken requirements found.` · `All checks passed!` |
| Backend Tests | `pytest -v` | **`27 passed in 20.15s`** (`0` failed, `0` summary warnings) |
| Live PostgreSQL Probe | 38 OpenAPI GETs + `INET` rollback test | `auth/me: 200 administrator`, `dashboard: 200`, `events/export: 200 text/csv`, `33/33` RLS, `42` `idx_*` |
| ML Lint & Tests | `ruff check .` · `pytest -v` | `All checks passed!` · **`5 passed, 6 warnings in 17.33s`** |
| Frontend Unit/Component | Vitest (`npm test`) | **`6/6` files, `21/21` tests passed** (`13.90s`, `e2e/` excluded) |
| Frontend E2E | Playwright (`e2e/homepage.spec.ts`) | **`2/2` Chromium specs passed** (`6.0s` each) |
| Frontend Static & Build | Prettier · ESLint · `tsc --noEmit` · `next build` | All exited `0` · **`34/34` routes built** |
| Responsive QA (Step 11.7) | Chromium at `1280x800`, `768x1024`, `390x844` | `0` console errors, `0` HTTP `>=400`, 3 layout defects fixed & re-verified |

Honest external/pending notes: live `POST http://localhost:5678/webhook/cybersentinel/critical-alert` returned `401 Unauthorized` (Basic Auth enabled on n8n Webhook node), no live Wazuh VM was reachable during this run, and `pip-audit` is not bundled locally. Full matrix: [docs/test-results.md](test-results.md).

---

## 20. Results and Discussion

### Actual UNSW-NB15 Held-Out Test Metrics (`82,332` Samples)

| Metric | Random Forest (`v1.0.0`) | Isolation Forest (`v1.0.0`) |
| :--- | :---: | :---: |
| **Accuracy** | **85.50%** (`0.854965`) | **73.13%** (`0.731320`) |
| **Precision** | **80.18%** (`0.801804`) | **78.46%** (`0.784609`) |
| **Recall** | **97.84%** (`0.978448`) | **70.58%** (`0.705771`) |
| **F1-Score** | **88.14%** (`0.881362`) | **74.31%** (`0.743105`) |
| **ROC-AUC** | **0.9779** (`0.977894`) | **0.7863** (`0.786337`) |
| **False Positive Rate** | `29.63%` (`0.296324`) | `23.74%` (`0.237378`) |
| **Confusion Matrix** | `TN=26,036`, `FP=10,964`, `FN=977`, `TP=44,355` | `TN=28,217`, `FP=8,783`, `FN=13,338`, `TP=31,994` |
| **Training Duration** | `7.08 s` | `1.59 s` |

**Top 5 Random Forest Features:** `ackdat` (`13.47%`), `tcprtt` (`11.56%`), `synack` (`10.37%`), `dload` (`6.84%`), `rate` (`5.44%`).

**Discussion:** High recall (`97.84%`) on Random Forest prioritizes catching attacks with very few false negatives (`977` out of `45,332`), at the trade-off of elevated FPR (`29.63%`) on the held-out UNSW-NB15 distribution—reinforcing why ML outputs serve **analyst triage only** alongside deterministic SIEM rules, never autonomous blocking. TCP handshake timing features (`ackdat`, `tcprtt`, `synack`) dominate discrimination, reflecting synthetic lab packet timing patterns that may shift on modern encrypted enterprise networks.

---

## 21. Security Considerations

- **Multi-Tenant Isolation:** Every query scopes by `organization_id` verified against `organization_members` in FastAPI **and** RLS policies across `33/33` PostgreSQL tables.
- **Injection & File Safety:** Parameterized SQLAlchemy ORM queries, XXE-safe XML checks (`<!DOCTYPE`/`<!ENTITY` rejected), path-traversal filtering, randomized storage keys, CSV formula neutralization, and ReportLab XML escaping.
- **SSRF & Credential Hygiene:** `N8N_WEBHOOK_BASE_URL` blocks non-HTTP(S) schemes, embedded credentials, and link-local/metadata IPs (`169.254.0.0/16`). Git history scan found zero leaked real API keys or `.env` files.
- **AI Safety:** Secret/email redaction before Gemini calls, prompt-injection delimiters treating logs/evidence as untrusted data, and zero shell/infrastructure execution rights.

---

## 22. Advantages and Limitations

### Advantages
- Single unified SOC, ML, vulnerability, SOAR, and forensics console instead of fragmented tools.
- Honest dataset isolation (`live` vs `imported` vs `synthetic`) and explicit `Not Evaluated` ML guards.
- Strong automated verification (`55` passing automated tests across backend, ML, Vitest, and Playwright).
- Safe-by-default academic controls (simulated playbooks, human approval gates, allowlisted private scans).

### Limitations
- Tamper-evident custody hashing does not guarantee judicial admissibility.
- UNSW-NB15 (`2015`) domain shift and elevated Random Forest FPR (`29.63%`).
- In-memory rate limiting resets on restart and is single-worker scoped.
- Local PostgreSQL hybrid mode requires syncing additional Supabase Cloud Auth users into `auth.users`.
- Live n8n `:5678` webhook currently has Basic Auth enabled (`401`), and `pip-audit` is not bundled locally.

---

## 23. Future Scope

1. Redis-backed distributed rate limiting and asynchronous background job queues (Celery/ARQ).
2. Retraining ML pipelines on modern encrypted flow datasets (e.g., CIC-IDS2017/2018 or live anonymized lab captures) with threshold calibration to reduce FPR.
3. Hardware write-blocker integration and RFC 3161 trusted timestamping for stronger forensic admissibility.
4. Automated CI/CD pipelines running `pip-audit`, Trivy container scans, Ruff, Vitest, and Playwright on every pull request.
5. Multi-region TLS production hosting with dedicated secret management (HashiCorp Vault / cloud KMS).

---

## 24. Conclusion

CyberSentinel AI successfully achieves its objective of uniting threat detection, correlation, incident response, tamper-evident digital forensics, reproducible ML evaluation, threat intelligence, guarded AI assistance, and automated reporting inside a secure, multi-tenant full-stack prototype. Rather than exaggerating readiness, the project rigorously documents actual metrics, automated and manual verification results, ethical safety guardrails, and honest limitations—providing a solid foundation for academic defense and future production hardening.

---

## 25. References

1. Moustafa, N., & Slay, J. (2015). *UNSW-NB15: A comprehensive data set for network intrusion detection systems*. Military Communications and Information Systems Conference (MilCIS), IEEE.
2. Breiman, L. (2001). *Random Forests*. Machine Learning, 45(1), 5–32.
3. Liu, F. T., Ting, K. M., & Zhou, Z. H. (2008). *Isolation Forest*. Eighth IEEE International Conference on Data Mining (ICDM).
4. Pedregosa, F., et al. (2011). *Scikit-learn: Machine Learning in Python*. Journal of Machine Learning Research, 12, 2825–2830.
5. Cichonski, P., Millar, T., Grance, T., & Scarfone, K. (2012). *Computer Security Incident Handling Guide (NIST SP 800-61 Rev. 2)*. NIST.
6. Kent, K., Chevalier, S., Grance, T., & Dang, H. (2006). *Guide to Integrating Forensic Techniques into Incident Response (NIST SP 800-86)*. NIST.
7. MITRE Corporation. *MITRE ATT&CK® Enterprise Matrix*. https://attack.mitre.org/
8. OWASP Foundation. *OWASP Top Ten Web Application Security Risks*. https://owasp.org/www-project-top-ten/
9. United Nations Department of Economic and Social Affairs. *Sustainable Development Goals (SDG 9 & SDG 16)*. https://sdgs.un.org/goals
10. Official Documentation: FastAPI (https://fastapi.tiangolo.com/), Next.js (https://nextjs.org/docs), Supabase (https://supabase.com/docs), Wazuh (https://documentation.wazuh.com/), Snort (https://www.snort.org/documents), n8n (https://docs.n8n.io/), and ReportLab (https://docs.reportlab.com/).
