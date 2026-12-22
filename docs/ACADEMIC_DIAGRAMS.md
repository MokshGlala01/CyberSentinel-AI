# CyberSentinel AI — Academic Diagrams (Editable Mermaid)

All 11 diagrams below reflect the actual implemented CyberSentinel AI codebase (`v1.0.0`, migrations `001`–`014`, 16 FastAPI routers, UNSW-NB15 ML pipelines, and isolated lab deployment).

---

## 1. System Architecture Diagram

```mermaid
flowchart TB
    subgraph Client["Presentation Tier (Next.js 16 + React 19)"]
        UI["SOC Console (25+ Routes)\nTailwind CSS · Shadcn UI · Recharts · R3F Globe"]
        DEMO["Public Demo Mode\n(RFC 5737 Synthetic Telemetry)"]
    end

    subgraph Auth["Identity & Realtime (Supabase Cloud)"]
        SUPAAUTH["Supabase Auth (JWT)\nLogin · Register · Reset · Callback"]
        SUPART["Supabase Realtime\n(Org-Scoped Channels)"]
    end

    subgraph API["Backend Orchestration Tier (FastAPI / Python)"]
        MW["SecurityHeadersMiddleware\nRateLimitMiddleware · Explicit CORS"]
        AUTHDEP["JWT Verification & RBAC\n(administrator · soc_analyst · viewer)"]
        ROUTERS["16 Versioned Routers (/api/v1/*)\nSIEM · Correlation · IR · Forensics · ML\nCTI · Assessment · AI · Automation · Reports"]
        REPORTLAB["ReportLab PDF & Safe CSV Engine"]
    end

    subgraph Data["Persistence & Artifact Tier"]
        PG[("PostgreSQL (33 Tables)\nRLS 33/33 · 42 idx_* Indexes\nImmutable audit_logs & chain_of_custody")]
        VAULT["Private Storage Vault\n(evidence & reports buckets / .local_vault)"]
        MLMODELS["Joblib Artifacts (ml/models/)\nRandom Forest v1.0.0 · Isolation Forest v1.0.0"]
    end

    subgraph External["External APIs (Optional Server-Side Keys)"]
        CTI["VirusTotal · AbuseIPDB · NVD CVE v2.0"]
        GEMINI["Google Gemini API\n(Redacted + Injection-Guarded)"]
    end

    subgraph PrivateLab["Authorized Private Lab (Isolated Network)"]
        WAZUH["Wazuh Indexer (:9200) & API (:55000)\nTLS + Custom CA Verification"]
        SNORT["Snort IDS Logs & Offline Samples"]
        N8N["n8n SOAR (127.0.0.1:5678)\n6 HMAC-Verified Workflows"]
        SCANS["Nmap XML / OWASP ZAP JSON Imports\nRead-Only Private HTTP/TLS Checks"]
    end

    UI -->|HTTPS + Bearer JWT| MW
    DEMO -.-> UI
    UI <--> SUPAAUTH
    UI <--> SUPART
    MW --> AUTHDEP --> ROUTERS
    ROUTERS --> REPORTLAB
    ROUTERS --> PG
    ROUTERS --> VAULT
    ROUTERS --> MLMODELS
    ROUTERS -->|Server Keys + TTL Cache| CTI
    ROUTERS -->|Redacted Context| GEMINI
    ROUTERS -->|HMAC-SHA256 Webhook| N8N
    WAZUH -->|TLS Polling| ROUTERS
    SNORT -->|Adapter Parse| ROUTERS
    SCANS -->|XXE-Safe Import| ROUTERS
```

---

## 2. Use Case Diagram

```mermaid
flowchart LR
    ADMIN(["Administrator"])
    ANALYST(["SOC Analyst"])
    VIEWER(["Viewer"])
    SENSOR(["Wazuh / Snort Sensor"])
    N8N(["n8n SOAR Webhook"])

    subgraph Platform["CyberSentinel AI Boundary"]
        UC1["UC-01: Register, Login & Reset Password"]
        UC2["UC-02: Manage Users, Roles & Org Settings"]
        UC3["UC-03: Configure Integrations & Approve Scans"]
        UC4["UC-04: Ingest & Normalize SIEM Events"]
        UC5["UC-05: Configure & Run Correlation Rules"]
        UC6["UC-06: Triage Alerts & Manage 6-Stage Incidents"]
        UC7["UC-07: Execute Simulated Playbooks (Approval Gate)"]
        UC8["UC-08: Manage Forensic Cases, Evidence & SHA-256 Verify"]
        UC9["UC-09: Run UNSW-NB15 ML Scoring & Batch CSV"]
        UC10["UC-10: Lookup Threat Intel IOCs & CVEs"]
        UC11["UC-11: Import Nmap XML / ZAP JSON Reports"]
        UC12["UC-12: Query Guarded AI Assistant"]
        UC13["UC-13: Generate & Download Signed PDF/CSV Reports"]
        UC14["UC-14: View Dashboards & Read Audit Logs"]
        UC15["UC-15: Deliver Signed Callback Status Logs"]
    end

    ADMIN --> UC1
    ADMIN --> UC2
    ADMIN --> UC3
    ADMIN --> UC5
    ADMIN --> UC11
    ADMIN --> UC14

    ANALYST --> UC1
    ANALYST --> UC4
    ANALYST --> UC6
    ANALYST --> UC7
    ANALYST --> UC8
    ANALYST --> UC9
    ANALYST --> UC10
    ANALYST --> UC11
    ANALYST --> UC12
    ANALYST --> UC13
    ANALYST --> UC14

    VIEWER --> UC1
    VIEWER --> UC14
    VIEWER --> UC13

    SENSOR --> UC4
    N8N --> UC15
```

---

## 3. Entity-Relationship (ER) Diagram (All 33 Tables)

```mermaid
erDiagram
    organizations ||--o{ organization_members : "has"
    profiles ||--o{ organization_members : "joins"
    organizations ||--o{ profiles : "default_org"

    organizations ||--o{ assets : "owns"
    assets ||--o{ agents : "hosts"
    organizations ||--o{ agents : "scopes"
    organizations ||--o{ security_events : "scopes"
    assets ||--o{ security_events : "emits"
    agents ||--o{ security_events : "collects"

    organizations ||--o{ correlation_rules : "defines"
    organizations ||--o{ alerts : "scopes"
    correlation_rules ||--o{ alerts : "triggers"
    security_events ||--o{ alerts : "generates"
    assets ||--o{ alerts : "impacts"

    organizations ||--o{ incidents : "scopes"
    incidents ||--o{ incident_alerts : "links"
    alerts ||--o{ incident_alerts : "belongs_to"
    incidents ||--o{ incident_timeline : "logs"
    incidents ||--o{ investigation_notes : "notes"
    organizations ||--o{ response_playbooks : "defines"
    incidents ||--o{ playbook_executions : "runs"
    response_playbooks ||--o{ playbook_executions : "instantiates"

    organizations ||--o{ forensic_cases : "scopes"
    incidents ||--o{ forensic_cases : "investigates"
    forensic_cases ||--o{ evidence_files : "contains"
    incidents ||--o{ evidence_files : "attaches"
    evidence_files ||--o{ evidence_hashes : "digests"
    evidence_files ||--o{ chain_of_custody : "custody"
    evidence_files ||--o{ evidence_access_logs : "access_audit"
    forensic_cases ||--o{ investigation_notes : "documents"

    organizations ||--o{ threat_indicators : "curates"
    organizations ||--o{ threat_intel_lookups : "caches"
    organizations ||--o{ scan_jobs : "approves"
    assets ||--o{ scan_jobs : "targets"
    organizations ||--o{ vulnerability_findings : "tracks"
    assets ||--o{ vulnerability_findings : "exposes"
    scan_jobs ||--o{ vulnerability_findings : "discovers"

    organizations ||--o{ ml_models : "registers"
    ml_models ||--o{ ml_predictions : "scores"
    security_events ||--o{ ml_predictions : "evaluated"

    organizations ||--o{ ai_messages : "stores"
    organizations ||--o{ automation_workflows : "configures"
    automation_workflows ||--o{ automation_executions : "records"
    organizations ||--o{ report_records : "archives"
    organizations ||--o{ integration_settings : "configures"
    organizations ||--o{ integration_sync_logs : "audits"
    organizations ||--o{ notifications : "dispatches"
    organizations ||--o{ audit_logs : "enforces"
```

---

## 4. Level 0 Data Flow Diagram (Context Diagram)

```mermaid
flowchart LR
    OP["SOC Operator\n(Admin / Analyst / Viewer)"]
    SENSORS["Security Sensors\n(Wazuh / Snort / Nmap / ZAP)"]
    SUPA["Supabase Auth\n(Identity Provider)"]
    EXT["External Threat & AI APIs\n(VT / AbuseIPDB / NVD / Gemini)"]
    SOAR["n8n Automation\n(SMTP / Optional WhatsApp)"]

    SYS(("0.0\nCyberSentinel AI\nSOC & Forensics\nFramework"))

    OP -->|"Credentials, Log Files, Queries,\nCase & Evidence Actions, Approvals"| SYS
    SYS -->|"Dashboards, Alerts, Incidents,\nML Scores, PDF/CSV Reports"| OP

    SENSORS -->|"Raw Security Events, Agent Inventory,\nNmap XML / ZAP JSON Reports"| SYS
    SUPA <-->|"JWT Tokens & Auth Callbacks"| SYS
    SYS -->|"Validated IOC / CVE / Redacted Prompts"| EXT
    EXT -->|"Reputation Scores, CVEs, AI Explanations"| SYS
    SYS -->|"HMAC-Signed Event Webhooks"| SOAR
    SOAR -->|"Signed Delivery Status Callbacks"| SYS
```

---

## 5. Level 1 Data Flow Diagram

```mermaid
flowchart TB
    OP["SOC Operator"]
    RAW["JSON / CSV / XML / Wazuh / Snort Logs"]
    EXT["External APIs (CTI / Gemini / n8n)"]

    P1["1.0 Auth & RBAC\n(JWT + Org Isolation)"]
    P2["2.0 SIEM Ingestion &\nNormalization"]
    P3["3.0 Correlation &\nIncident Response"]
    P4["4.0 Digital Forensics &\nEvidence Vault"]
    P5["5.0 ML Threat Detection\n(RF & Isolation Forest)"]
    P6["6.0 CTI & Authorized\nVuln Assessment"]
    P7["7.0 AI Assistant, SOAR\n& Report Generator"]

    DS1[("D1: Org, Profiles,\nAssets, Agents")]
    DS2[("D2: security_events,\nalerts, rules")]
    DS3[("D3: incidents, timeline,\nplaybooks")]
    DS4[("D4: forensic_cases, evidence,\ncustody, private vault")]
    DS5[("D5: ml_models,\nml_predictions")]
    DS6[("D6: IOCs, lookups,\nscans, vulns")]
    DS7[("D7: ai_messages, workflows,\nreports, audit_logs")]

    OP -->|"Bearer JWT"| P1
    P1 <--> DS1
    RAW --> P2
    P2 -->|"Normalized + dedup_hash"| DS2
    DS2 --> P3
    P3 <--> DS3
    P3 -->|"Audit Record"| DS7
    OP -->|"Upload Evidence / Verify"| P4
    P4 <--> DS4
    P4 -->|"PDF Request"| P7
    DS2 -->|"34-Feature Flow Rows"| P5
    P5 --> DS5
    P6 <--> DS6
    P6 <--> EXT
    P7 <--> EXT
    DS2 --> P7
    DS3 --> P7
    DS4 --> P7
    DS5 --> P7
    DS6 --> P7
    P7 <--> DS7
    P7 -->|"Signed PDF / CSV"| OP
```

---

## 6. Sequence Diagram (End-to-End SOC Lifecycle)

```mermaid
sequenceDiagram
    actor Analyst as SOC Analyst
    participant UI as Next.js Console
    participant Auth as Supabase Auth
    participant API as FastAPI Backend
    participant DB as PostgreSQL (RLS)
    participant Vault as Private Storage Vault
    participant PDF as ReportLab Engine

    Analyst->>UI: Sign in with email/password
    UI->>Auth: Authenticate credentials
    Auth-->>UI: Signed JWT session
    Analyst->>UI: Import synthetic / sensor logs
    UI->>API: POST /api/v1/events/ingest (Bearer JWT)
    API->>API: Verify JWT, RBAC, normalize & SHA-256 dedup
    API->>DB: Insert security_events + audit_logs
    API-->>UI: 201 Created (ingested / skipped counts)

    Analyst->>UI: Run correlation engine
    UI->>API: POST /api/v1/correlation/evaluate
    API->>DB: Evaluate rules, create alerts & auto-incident
    API-->>UI: Linked alert + incident (status=New)

    Analyst->>UI: Upload forensic evidence file
    UI->>API: POST /api/v1/forensics/evidence/upload
    API->>API: Validate extension, block traversal, compute SHA-256
    API->>Vault: Store under randomized UUID key
    API->>DB: Insert evidence_files, hashes & chained custody row
    API-->>UI: 201 Created (SHA-256 verified)

    Analyst->>UI: Re-verify integrity & resolve incident
    UI->>API: POST /api/v1/forensics/evidence/{id}/verify
    API->>Vault: Read bytes & recompute SHA-256
    API->>DB: Log evidence_access_logs & custody entry
    API-->>UI: integrity_status=verified

    Analyst->>UI: Generate & download PDF report
    UI->>API: POST /api/v1/reports/generate
    API->>PDF: Render XML-escaped ReportLab PDF
    API->>Vault: Persist report artifact
    API-->>UI: report_id + short-lived signed download URL
    UI->>API: GET /api/v1/reports/{id}/download?token=...
    API-->>UI: application/pdf (nosniff, no-store)
```

---

## 7. Activity Diagram (Analyst Triage & Investigation)

```mermaid
flowchart TD
    START(["Start: Security Event Received"]) --> NORM["Normalize Fields & Compute dedup_hash"]
    NORM --> DUP{"Duplicate\nEvent?"}
    DUP -- "Yes" --> SKIP["Increment skipped_count"] --> END(["End"])
    DUP -- "No" --> STORE["Store in security_events (live / imported / synthetic)"]
    STORE --> CORR{"Matches Enabled\nCorrelation Rule?"}
    CORR -- "No" --> MLCHK{"Has 34 UNSW-NB15\nFlow Features?"}
    MLCHK -- "Yes" --> SCORE["Score with RF / Isolation Forest"]
    MLCHK -- "No" --> NE["Mark ML Status: Not Evaluated"]
    CORR -- "Yes" --> ALERT["Create Alert (Confidence + Cooldown Check)"]
    ALERT --> FP{"Analyst Marks\nFalse Positive?"}
    FP -- "Yes" --> CLOSEFP["Record Note & Close Alert"] --> END
    FP -- "No" --> INC["Create / Link Incident Case"]
    INC --> PLAY["Propose Defensive Playbook (Simulated Default)"]
    PLAY --> APR{"Human Approval\nGranted?"}
    APR -- "No" --> WAIT["Remain in Containment Proposed"]
    APR -- "Yes" --> SIM["Log Playbook Execution & Timeline"]
    SIM --> FOR["Optional: Forensic Case & SHA-256 Evidence"]
    FOR --> RES["Resolve, Complete PIR & Generate PDF Report"]
    RES --> END
    SCORE --> END
    NE --> END
```

---

## 8. Machine Learning Training Workflow (`ml/`)

```mermaid
flowchart LR
    RAW["UNSW-NB15 Dataset\nTrain: 175,341 rows\nTest: 82,332 rows"] --> DEDUP["Clean & Deduplicate\nTrain retained: 92,357\nRemoved: 82,984 dups\nMissing cells: 0"]
    DEDUP --> SPLIT["Preserve Fixed Split\nSeed = 42 · Zero Leakage"]
    SPLIT --> PIPE["Fit Preprocessing ONLY on Train\n3 Categorical (proto, service, state)\n31 Numeric Flow Features"]
    PIPE --> RF["Random Forest\n(n_estimators=120,\nmin_samples_leaf=2)\n7.08s"]
    PIPE --> IF["Isolation Forest\n(Normal Baseline Subset,\nn_estimators=150,\ncontamination=0.1)\n1.59s"]
    RF --> EVAL["Held-Out Test Evaluation\n(82,332 rows)\nRF Acc 85.50% · AUC 0.9779\nIF Acc 73.13% · AUC 0.7863"]
    IF --> EVAL
    EVAL --> ART["Serialize with Joblib\nrandom_forest.joblib\nisolation_forest.joblib\nmodel_evaluation_report.json"]
    ART --> SERVE["FastAPI /api/v1/ml/*\nStrict 34-Feature Schema Guard\nRaw Alert Logs -> Not Evaluated"]
```

---

## 9. Incident Response Workflow (Exact 6-Stage Lifecycle)

```mermaid
stateDiagram-v2
    [*] --> New : Manual or Correlation Rule Auto-Create
    New --> Triaged : Assign SOC Analyst & Severity
    Triaged --> Investigating : Correlate Alerts, Events & CTI
    Investigating --> ContainmentProposed : Select Defensive Playbook (Simulated Default)
    ContainmentProposed --> Investigating : Reject / Need More Evidence
    ContainmentProposed --> Resolved : Human Approval & Verified Containment
    Resolved --> Closed : Complete Post-Incident Review & PDF Report
    Closed --> [*]
```

---

## 10. Digital Evidence Chain of Custody Diagram

```mermaid
flowchart LR
    FILE["Uploaded Evidence File\n(Allowed Extension, <=25 MB,\nNo Path Traversal)"] --> HASH["Backend SHA-256 Digest\n(H_file = sha256(bytes))"]
    HASH --> VAULT["Private Storage Vault\n(Randomized UUID Key)"]
    HASH --> C0["Custody Record #1\naction: uploaded\nprev_hash: GENESIS (0000...)\ncurrent_hash: sha256(payload + prev)"]
    C0 --> C1["Custody Record #2\naction: verified\nprev_hash: C0.current_hash\ncurrent_hash: sha256(payload + C0)"]
    C1 --> C2["Custody Record #N\naction: downloaded / exported\nprev_hash: C(N-1).current_hash\ncurrent_hash: sha256(payload + C(N-1))"]
    C2 --> VERIFY{"Recompute H_file &\nWalk Hash Chain"}
    VERIFY -- "All Match" --> OK["Integrity: VERIFIED\n(Tamper-Evident Audit Trail)"]
    VERIFY -- "Mismatch" --> TAMPER["Integrity: TAMPERED\n(Flag Alert + Optional n8n Webhook)"]
```

> *Academic Note:* This hash-chained append-only ledger provides tamper-evident verification within the application database; it does not substitute for accredited legal write-blockers or RFC 3161 external timestamping.

---

## 11. Deployment Architecture (Public Demo vs Private Lab)

```mermaid
flowchart TB
    INTERNET(["Public Users / Evaluators"])

    subgraph PublicCloud["Public Cloud Tier (Synthetic Demo Only)"]
        VERCEL["Vercel (HTTPS)\nNext.js 16 Frontend\nvercel.json · Security Headers"]
        DEMOAPI["Optional Demo Backend (Docker)\nSynthetic RFC 5737 Data Only\nENVIRONMENT=production · HSTS"]
        SUPA["Supabase Cloud\nAuth (JWT + Callbacks)\nPostgreSQL (RLS 33/33) + Private Buckets"]
    end

    subgraph PrivateLab["Authorized Private Lab (Host-Only / Internal Network — NOT Public)"]
        DOCKER["Docker Compose (127.0.0.1)\nFastAPI Backend (:8000)\nml/models mounted read-only"]
        LOCALPG[("Local / Private PostgreSQL\nMigrations 001–014")]
        N8N["n8n SOAR Container\n(127.0.0.1:5678, private-lab profile)"]
        VBOX["VirtualBox Lab\nUbuntu Server · Wazuh (:9200/:55000)\nSnort IDS · Test Endpoint"]
    end

    INTERNET -->|HTTPS| VERCEL
    VERCEL -->|HTTPS + CORS| DEMOAPI
    VERCEL <-->|Auth / Callback| SUPA
    DEMOAPI --> SUPA

    DOCKER --> LOCALPG
    DOCKER -->|TLS + Custom CA| VBOX
    DOCKER -->|HMAC Webhook| N8N
    VBOX -.->|"Offline XML/JSON/Fast-Alert Exports"| DOCKER
```
