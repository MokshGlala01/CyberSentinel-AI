# CyberSentinel AI — 15-Slide Presentation Outline

**Total Presentation Time:** ~10–12 minutes (+ Q&A)  
**Design Theme:** Dark navy (`#070B14`), card slate (`#111827`), cyan accent (`#00D9FF`), purple accent (`#6366F1`), Space Grotesk headings, JetBrains Mono metrics.

---

| Slide # | Title | Key Content Points | Visual / Screenshot | Time |
| :---: | :--- | :--- | :--- | :---: |
| **1** | **Title Slide** | CyberSentinel AI — *An Intelligent Cybersecurity Threat Detection, Incident Response and Digital Forensics Framework*; Tagline: *Detect. Investigate. Respond. Protect.* TY B.Tech, Student Name(s), Guide, Department, College, Year `2026–2027`. | Custom SVG shield logo + dark grid background | `0:30` |
| **2** | **Problem Statement & Motivation** | Fragmented SOC tools (SIEM, NIDS, vuln scanners, forensic folders); alert fatigue; broken evidence chain of custody; opaque ML prototypes with data leakage; lack of safe human-in-the-loop workflows. | Before vs. After fragmentation graphic | `0:45` |
| **3** | **Project Objectives** | 6 concise goals: Unified SIEM ingestion, rule correlation & 6-stage IR, tamper-evident SHA-256 forensics, leak-free UNSW-NB15 ML, CTI + authorized lab assessment, zero-trust RBAC & reporting. | Icon checklist grid | `0:40` |
| **4** | **Existing vs. Proposed System** | Comparison table: Log normalization, dataset isolation, RBAC/RLS, ML schema guards, chain-of-custody hashing, simulated playbooks, automated PDF reports. | 2-column comparison table | `0:45` |
| **5** | **SDG 9 & SDG 16 Alignment** | SDG 9.1/9.c (resilient digital infrastructure & innovation); SDG 16.6/16.10 (accountable institutions, immutable audit trails, tamper-evident forensic records). | SDG 9 & 16 icon badges + summary | `0:40` |
| **6** | **System Architecture** | 3-tier monorepo + Supabase Auth/RLS + optional private VirtualBox lab (Wazuh, Snort, n8n `127.0.0.1:5678`). Clear separation between Public Demo Mode and Private Lab. | Mermaid Diagram 1 (`ACADEMIC_DIAGRAMS.md`) | `1:00` |
| **7** | **Technology Stack** | Next.js `16.5.1`, React `19`, TypeScript, Tailwind `4`, Shadcn UI, Recharts; FastAPI `0.166.0`, SQLAlchemy `2.0`, ReportLab; PostgreSQL (`33` tables, `33/33` RLS); Scikit-learn (`UNSW-NB15`); n8n, Wazuh, Snort. | Layered stack matrix | `0:35` |
| **8** | **Database Design & Multi-Tenant Security** | `33` org-scoped tables (`001`–`014`), `42` `idx_*` indexes, `PgInetAsString` for PG `INET`, RLS everywhere, immutable `audit_logs` & `chain_of_custody` triggers, private buckets, `admin`/`soc_analyst`/`viewer` RBAC. | Mermaid Diagram 3 (compact ER overview) | `0:50` |
| **9** | **SIEM Ingestion & Alert Correlation** | Multi-format adapters (`JSON`, `CSV`, `Windows Event XML`, `Linux auth`, `Wazuh`, `Snort`); SHA-256 deduplication; isolated `live`/`imported`/`synthetic` modes (`220` RFC 5737 demo events); threshold/window/cooldown rules. | `docs/screenshots/events-siem.png` | `0:50` |
| **10** | **Incident Response & Defensive Playbooks** | Exact 6-stage lifecycle (`New -> Triaged -> Investigating -> Containment Proposed -> Resolved -> Closed`); 4 defensive playbooks defaulting to **simulated mode** with human approval gates. | `docs/screenshots/incidents-desktop.png` + State Diagram 9 | `0:50` |
| **11** | **Digital Forensics & Chain of Custody** | Incident-linked cases, strict upload validation, randomized UUID vault keys, backend SHA-256 digests, append-only `prev_hash -> current_hash` ledger, tamper mismatch detection, ReportLab PDF disclaimer. | `docs/screenshots/forensics-cases.png` + Custody Diagram 10 | `0:55` |
| **12** | **Machine Learning Engine (UNSW-NB15)** | Deduplication (`175,341 -> 92,357` train; `82,332` test); train-only preprocessing (`seed=42`); **RF**: `85.50%` acc, `97.84%` recall, `0.9779` AUC, `29.63%` FPR; **IF**: `73.13%` acc, `0.7863` AUC; strict 34-feature guard (`Not Evaluated` for raw alerts). | Confusion matrix & ROC summary table | `1:00` |
| **13** | **CTI, Assessment, AI Assistant & n8n SOAR** | VirusTotal/AbuseIPDB/NVD TTL cache; XXE-safe Nmap XML & ZAP JSON imports; private-only HTTP/TLS checks; redacted/injection-guarded Gemini copilot + rule fallback; 6 HMAC n8n workflow templates & 7-type PDF/CSV Center. | `docs/screenshots/endpoints-agents.png` + `docs/screenshots/reports-mobile.png` | `0:50` |
| **14** | **Testing, Security Audit & Responsive QA** | `27` backend Pytest (`0` summary warnings), `5` ML Pytest, `21` Vitest, `2` Playwright Chromium, `34/34` Next.js build, `0` console/HTTP errors across `1280px`/`768px`/`390px`, `BUG-01..03` PG/E2E fixes, zero-secret Git audit. | QA scorecard table + `docs/screenshots/login-portal.png` | `0:50` |
| **15** | **Limitations, Future Scope & Conclusion** | Honest boundaries (tamper-evident ≠ court-admissible, RF FPR `29.63%`, simulated containment, n8n `:5678` Basic Auth toggle needed for live test, no cloud deploy performed). Future: Redis rate limits, CIC-IDS2017/modern flow retraining, RFC 3161 timestamping, CI/CD. Live Demo cue & Q&A. | Roadmap + Q&A slide | `0:50` |

**Tips for Delivery:**
- Keep live screenshots crisp; emphasize *why* you removed `82,984` duplicate rows in UNSW-NB15 and *why* containment defaults to simulated mode — examiners consistently reward engineering honesty.
- Keep `docs/DEMO_SCRIPTS.md` open on a second screen for the live walkthrough right after Slide 14 or 15.
