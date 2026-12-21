# CyberSentinel AI — Implementation Plan

**Project Title:** CyberSentinel AI — An Intelligent Cybersecurity Threat Detection, Incident Response and Digital Forensics Framework  
**Tagline:** *Detect. Investigate. Respond. Protect.*

---

## Phase 1: Foundation, Monorepo Setup & Core Connectivity *(Complete)*

- Monorepo directory layout, Next.js App Router, FastAPI modular backend (`/api/v1/health`), ML scaffold, Dockerfiles, `.env.example`, `.gitignore`, and initial architecture docs.

---

## Phase 2: Complete Enterprise Frontend Development *(Complete)*

- CyberSentinel AI design system (`#070B14`, `#0D1424`, `#111827`, `#00D9FF`, `#6366F1`), local typography, custom SVG shield logo, animated landing page & 3D security globe, auth screens, collapsible dashboard sidebar, `Ctrl+K` command palette, and all 25 routes verified in headless Chromium.

---

## Phase 3: Supabase Database, Authentication & Authorization *(Complete)*

- Modular 25-table SQL migrations (`001`–`006`), `seed.sql`, Row Level Security (RLS), anti-privilege-escalation policies, immutable `audit_logs` & `chain_of_custody`, private `evidence` & `reports` buckets, Realtime publication, FastAPI JWT/RBAC, and `@supabase/ssr` authentication flows.

---

## Phase 4: FastAPI Backend & Centralized SIEM Security Event Monitoring *(Complete)*

**Objectives:**
- Modular FastAPI architecture (`repositories/`, `adapters/`, `schemas/`, `services/`, `core/exceptions.py`, `core/rate_limit.py`, Swagger OpenAPI docs).
- Versioned REST endpoints: `/api/v1/health`, `/api/v1/dashboard`, `/api/v1/events` (`ingest`, `import`, `synthetic-seed`, `export`, `{event_id}`), `/api/v1/alerts`, `/api/v1/assets`, `/api/v1/agents`, `/api/v1/notifications`, `/api/v1/integrations`.
- Multi-format SIEM log ingestion & normalization (`json`, `csv`, `windows_event`, `linux_auth`, `wazuh`, `snort`, `synthetic`) with SHA-256 deduplication, pagination, search, severity/date/source filters, formula-safe CSV export, and strict live vs. imported vs. synthetic dataset isolation.
- Isolated 220-event synthetic dataset using RFC 5737 documentation IPs (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) and API-driven dashboard calculations with explicit non-real-time dataset indicators.

---

## Phase 5: Alert Correlation & Incident Response Management *(Complete)*

**Objectives:**
- Configurable rule-based SIEM event correlation engine (`failed_auth`, `repeated_source`, `file_integrity`, `high_severity_sensor`, `endpoint_suspicious`) with thresholds, sliding time windows, cooldown suppression, alert deduplication, confidence scoring, and rule versioning.
- Full Alert triage workspace (`/api/v1/alerts`, `/dashboard/alerts`) supporting linked events, analyst assignment, investigation notes, false-positive marking, and incident escalation.
- Full 6-stage Incident Response lifecycle (`New -> Triaged -> Investigating -> Containment Proposed -> Resolved -> Closed`) with manual/auto case creation, investigation timeline, notes, evidence references, post-incident review, audit history, and 4 defensive playbooks defaulting to simulated containment with explicit human approval gates.

---

## Phase 6: Digital Forensics & Secure Evidence Management *(Complete)*

**Objectives:**
- Incident-linked forensic investigation cases (`forensic_cases`), forensic notes, and chronological timeline reconstruction across SIEM, alerts, incidents, evidence, and examiner notes.
- Secure private evidence storage (`evidence_storage.py`, `009_digital_forensics_cases.sql`) enforcing permitted file extensions, executable/script rejection, path-traversal checks, randomized UUID storage keys, backend SHA-256 hashing, MIME/metadata extraction, expiring signed download URLs, and immutable access logs with zero external AI transmission.
- Deterministic append-only SHA-256 chain-of-custody records, recomputed integrity verification & tamper detection, ReportLab PDF forensic report generation with explicit academic non-admissibility disclaimer, and dedicated Forensics & Evidence dashboard routes.

---

## Phase 7: Wazuh SIEM & Snort IDS Integration *(Complete)*

**Objectives:**
- Build server-side **Wazuh Indexer (`:9200`)** and **Wazuh Server API (`:55000`)** connectors with strict TLS & custom CA certificate verification (`WAZUH_CA_CERT`), JWT/Basic auth, agent inventory sync (`assets` + `agents`), incremental `@timestamp` alert/FIM/auth ingestion, CVE vulnerability sync (`vulnerability_findings`), and SHA-256 deduplication (`010_sensor_integrations_sync.sql`).
- Implement structured **Snort IDS** JSON and fast-alert (`gid:sid:rev`) ingestion with configurable priority-to-severity mapping, duplicate detection, and safe offline sample fallbacks in `security-lab/sample-logs/`.
- Deliver live API-driven **Integration Health Settings (`/dashboard/integrations`)** and **Network Monitoring & Observed Topology (`/dashboard/network`)** UI alongside isolated VirtualBox lab hardening docs (`docs/SECURITY_INTEGRATIONS.md`).

---

## Phase 8: Machine Learning-Based Threat Detection *(Complete)*

**Objectives:**
- Build reproducible Scikit-learn **Random Forest** (supervised intrusion classification) and **Isolation Forest** (unsupervised anomaly detection) pipelines on UNSW-NB15 (`ml/preprocessing/`, `ml/training/`, `ml/evaluation/`, `ml/models/`).
- Enforce train-only fitting (`seed=42`), strict 34-feature flow schema validation, and explicit `Not Evaluated` handling for incompatible Wazuh/Snort alert schemas.
- Expose FastAPI `/api/v1/ml/*` endpoints (`011_ml_threat_detection.sql`), CSV batch scoring, prediction persistence, and interactive AI Detection visualizations (`/dashboard/ai-detection`).

---

## Phase 9: Cyber Threat Intelligence & Authorized Vulnerability Assessment *(Complete)*

**Objectives:**
- Implement server-side Threat Intelligence adapters (`VirusTotal`, `AbuseIPDB`, `NVD CVE v2.0`, `MITRE ATT&CK`) with IP/domain/SHA-256 lookups, IOC lifecycle management, 15m TTL caching, and rate-limit handling (`012_threat_intel_and_vuln_assessment.sql`, `/api/v1/cti/*`).
- Implement authorized asset inventory verification, Admin scan approval workflows, XXE-safe **Nmap XML** & **OWASP ZAP JSON** report imports, strictly allowlisted non-destructive HTTP header & TLS checks, remediation tracking, and signed ReportLab PDF reports (`/api/v1/assessment/*`).
- Upgrade `/dashboard/intelligence`, `/dashboard/scans`, `/dashboard/vulnerabilities`, and `/dashboard/endpoints` with clear live vs. synthetic Demo Mode separation.

---

## Phase 10: AI Cybersecurity Assistant, n8n Automation & Report Generation *(Complete)*

**Objectives:**
- Integrate server-side **Gemini** SOC copilot (`GEMINI_API_KEY`) with credential redaction, prompt-injection guardrails, org-isolated context, and rule-based fallback (`013_ai_automation_and_reports.sql`, `/api/v1/ai/*`, `/dashboard/ai-assistant`).
- Provide 6 importable **n8n** workflow JSON templates (`automation/workflows/`) with HMAC-SHA256 webhook verification, idempotency, retry handling, rate limits, in-app/SMTP/optional WhatsApp delivery channels, and execution logs (`/api/v1/automation/*`, `/dashboard/automation`).
- Build a **ReportLab PDF & CSV Report Generation Center** covering all 7 report types with branding, findings, evidence references, limitations, previews, and signed downloads (`/api/v1/reports/*`, `/dashboard/reports`).

---

## Phase 11: Comprehensive Testing, Security Review, Debugging & Performance Optimization *(Complete)*

**Objectives:**
- Execute full static, AST auth, RLS, XSS, SQLi, SSRF, path-traversal, CORS, security-header, and dependency audits; remediate all discovered issues (`docs/security-review.md`).
- Add composite database indexes (`014_performance_indexes.sql`), React error/loading boundaries, mobile wrapping, and accessibility polish.
- Execute full backend E2E lifecycle tests (`test_phase11_security_e2e.py`), ML tests, production builds, and 25-route desktop/tablet/mobile browser verification (`docs/testing.md`, `docs/test-results.md`, `docs/known-limitations.md`).
