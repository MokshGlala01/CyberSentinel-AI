# CyberSentinel AI — UN SDG 9 & SDG 16 Mapping

This mapping links specific architectural and security features of **CyberSentinel AI** to relevant **United Nations Sustainable Development Goals (SDGs)** with honest, concrete justification grounded in implemented functionality.

---

## 1. SDG 9 — Industry, Innovation and Infrastructure

> *Build resilient infrastructure, promote inclusive and sustainable industrialization and foster innovation.*

| Relevant Target | How CyberSentinel AI Contributes (Implemented Feature) | Justification & Measurable Artifact |
| :--- | :--- | :--- |
| **Target 9.1:** Develop quality, reliable, sustainable and resilient infrastructure | Unified SIEM ingestion (`JSON`, `CSV`, `Windows Event XML`, `Linux auth`, `Wazuh`, `Snort`), TLS/CA-verified sensor connectors, health/readiness endpoints (`/api/v1/health`), observed network topology, and authorized private-lab vulnerability report imports (`Nmap XML` / `OWASP ZAP JSON`). | Improves cyber resilience of critical web servers, databases, and institutional networks by consolidating threat detection, posture monitoring, and remediation tracking into one open, modular stack rather than relying on costly proprietary suites. |
| **Target 9.5:** Enhance scientific research and upgrade technological capabilities | Reproducible Scikit-learn ML pipelines (`ml/`) trained on the public UNSW-NB15 benchmark with duplicate removal (`82,984` duplicates removed), fixed seed (`42`), train-only preprocessing, and published held-out metrics (`RF ROC-AUC 0.9779`, `IF ROC-AUC 0.7863`). | Demonstrates rigorous, leak-free applied AI engineering for intrusion detection, including honest schema guards (`Not Evaluated` for incompatible raw alerts) and explicit domain-shift documentation. |
| **Target 9.b / 9.c:** Domestic technology development & accessible innovation | Built entirely on open-source core frameworks (Next.js, FastAPI, PostgreSQL/Supabase, Scikit-learn, ReportLab, n8n) with an offline synthetic Demo Mode (`RFC 5737` IPs) requiring zero paid licenses or live lab hardware for academic evaluation. | Lowers barriers for students, universities, and small organizations to study and deploy modern SOC architecture responsibly. |

---

## 2. SDG 16 — Peace, Justice and Strong Institutions

> *Promote peaceful and inclusive societies for sustainable development, provide access to justice for all and build effective, accountable and inclusive institutions at all levels.*

| Relevant Target | How CyberSentinel AI Contributes (Implemented Feature) | Justification & Measurable Artifact |
| :--- | :--- | :--- |
| **Target 16.6:** Develop effective, accountable and transparent institutions at all levels | Multi-tenant **Row Level Security (`33/33` tables)**, server-side **RBAC** (`administrator`, `soc_analyst`, `viewer`), anti-privilege-escalation checks, **immutable `audit_logs`** (`UPDATE`/`DELETE` blocked via PostgreSQL triggers), and explicit human approval gates before non-simulated containment playbooks. | Prevents unauthorized data access, enforces separation of duties, tracks every operator decision and cross-org denial, and eliminates opaque autonomous destructive actions. |
| **Target 16.10:** Ensure public access to information and protect fundamental freedoms | Privacy-conscious **AI Assistant** redacting API keys, passwords, tokens, and emails prior to external Gemini calls; **zero automatic transmission of forensic evidence files** to external AI or CTI providers; explicit **Demo Mode vs. Live DB** labeling across UI and reports. | Protects sensitive institutional/user data from accidental leakage and prevents synthetic demonstrations from being misrepresented as real security incidents. |
| **Target 16.3 / Rule of Law (Supporting Role)** | **Digital Forensics Case Management** with backend **SHA-256 hashing**, randomized private storage keys, immutable access logs, and deterministic **hash-chained `chain_of_custody`** (`prev_hash -> current_hash`) with tamper mismatch detection and ReportLab PDF documentation. | Strengthens institutional evidence integrity and accountability during cybercrime investigations. *(Explicit disclaimer: as an academic prototype, it provides tamper-evident records and does not claim formal judicial admissibility without accredited forensic procedures.)* |

---

## 3. Responsible & Ethical Boundaries

- **Defensive Only:** No exploit automation, credential brute-forcing, stealth scanning, or public-target scanning.
- **Human-in-the-Loop:** ML predictions and AI recommendations assist analysts only; containment actions default to simulated mode and require explicit approval.
- **Transparency:** Actual limitations (domain shift, `29.63%` RF FPR, local auth-stub sync, unverified live n8n Basic Auth node) are documented openly alongside achievements.
