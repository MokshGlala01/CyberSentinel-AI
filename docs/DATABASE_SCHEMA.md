# CyberSentinel AI — Database Schema, ER Diagram & Data Dictionary

**Target Engine:** Supabase PostgreSQL 15+  
**Migrations:**
- [001_initial_schema.sql](file:///c:/Users/Dell/Desktop/CyberSentinel-AI/supabase/migrations/001_initial_schema.sql) — Organizations, profiles, organization_members, assets, agents
- [002_security_events.sql](file:///c:/Users/Dell/Desktop/CyberSentinel-AI/supabase/migrations/002_security_events.sql) — Security events, correlation rules, alerts
- [003_incident_management.sql](file:///c:/Users/Dell/Desktop/CyberSentinel-AI/supabase/migrations/003_incident_management.sql) — Incidents, incident_alerts, incident_timeline, investigation_notes
- [004_digital_forensics.sql](file:///c:/Users/Dell/Desktop/CyberSentinel-AI/supabase/migrations/004_digital_forensics.sql) — Evidence files, hashes, immutable chain_of_custody, report_records, immutable audit_logs
- [005_ml_and_intelligence.sql](file:///c:/Users/Dell/Desktop/CyberSentinel-AI/supabase/migrations/005_ml_and_intelligence.sql) — Threat indicators, vulnerability_findings, scan_jobs, ml_models, ml_predictions, notifications, automation_workflows, integration_settings
- [006_security_policies.sql](file:///c:/Users/Dell/Desktop/CyberSentinel-AI/supabase/migrations/006_security_policies.sql) — RLS policies across all 25 tables, signup trigger, private `evidence` & `reports` buckets, Realtime publication
- [007_siem_event_normalization.sql](file:///c:/Users/Dell/Desktop/CyberSentinel-AI/supabase/migrations/007_siem_event_normalization.sql) — Normalized SIEM fields (`hostname`, `protocol`, `event_category`, `rule_id`, `description`, `raw_event_ref`, `dedup_hash`, `ingest_source_type`, `is_synthetic`) and live-vs-synthetic isolation constraints
- [008_correlation_and_incident_response.sql](file:///c:/Users/Dell/Desktop/CyberSentinel-AI/supabase/migrations/008_correlation_and_incident_response.sql) — Rule versioning, cooldowns, false-positive metadata, playbook simulation logs, and incident post-review columns
- [009_digital_forensics_cases.sql](file:///c:/Users/Dell/Desktop/CyberSentinel-AI/supabase/migrations/009_digital_forensics_cases.sql) — `forensic_cases`, SHA-256 hash-chained `chain_of_custody` (`previous_hash`, `current_hash`), immutable `evidence_access_logs`, and forensic PDF reports
- [010_sensor_integrations_sync.sql](file:///c:/Users/Dell/Desktop/CyberSentinel-AI/supabase/migrations/010_sensor_integrations_sync.sql) — Immutable `integration_sync_logs` and indexes for agent telemetry & vulnerability sync
- [011_ml_threat_detection.sql](file:///c:/Users/Dell/Desktop/CyberSentinel-AI/supabase/migrations/011_ml_threat_detection.sql) — Extended `ml_models` and `ml_predictions` (`model_version`, `attack_probability`, `evaluation_status` / `not_evaluated` guards)
- [seed.sql](file:///c:/Users/Dell/Desktop/CyberSentinel-AI/supabase/seed.sql) — Multi-organization demonstration dataset

---

## 1. Entity Relationship Diagram (Mermaid)

```mermaid
erDiagram
    organizations ||--o{ organization_members : "has members"
    profiles ||--o{ organization_members : "belongs to"
    organizations ||--o{ profiles : "default org"

    organizations ||--o{ assets : "owns"
    assets ||--o{ agents : "hosts"
    organizations ||--o{ agents : "scopes"

    organizations ||--o{ security_events : "scopes"
    assets ||--o{ security_events : "emits"
    agents ||--o{ security_events : "collects"

    organizations ||--o{ correlation_rules : "defines"
    organizations ||--o{ alerts : "scopes"
    security_events ||--o{ alerts : "triggers"
    correlation_rules ||--o{ alerts : "matches"
    assets ||--o{ alerts : "impacts"

    organizations ||--o{ incidents : "scopes"
    incidents ||--o{ incident_alerts : "groups"
    alerts ||--o{ incident_alerts : "linked to"
    incidents ||--o{ incident_timeline : "tracks"
    incidents ||--o{ investigation_notes : "documents"

    incidents ||--o{ evidence_files : "stores"
    evidence_files ||--o{ evidence_hashes : "verified by"
    evidence_files ||--o{ chain_of_custody : "audited by"

    organizations ||--o{ threat_indicators : "curates"
    organizations ||--o{ vulnerability_findings : "tracks"
    assets ||--o{ vulnerability_findings : "exposes"
    organizations ||--o{ scan_jobs : "schedules"
    assets ||--o{ scan_jobs : "targets"

    organizations ||--o{ ml_models : "registers"
    ml_models ||--o{ ml_predictions : "scores"
    security_events ||--o{ ml_predictions : "evaluated"

    organizations ||--o{ notifications : "dispatches"
    profiles ||--o{ notifications : "receives"
    organizations ||--o{ automation_workflows : "runs"
    organizations ||--o{ report_records : "archives"
    organizations ||--o{ integration_settings : "configures"
    organizations ||--o{ audit_logs : "records"
```

---

## 2. Data Dictionary (All 25 Tables)

| # | Table | Primary Key | Organization Scope | Purpose & Key Constraints |
| :--- | :--- | :--- | :--- | :--- |
| 1 | `organizations` | `id` (UUID) | Self | Tenant root (`slug` unique regex `^[a-z0-9-]+$`, `plan_tier` check). |
| 2 | `profiles` | `id` (UUID -> `auth.users`) | `default_organization_id` | Operator identity synced via `handle_new_user()` trigger (`email` unique). |
| 3 | `organization_members` | `id` (UUID) | `organization_id` | RBAC assignment (`administrator`, `soc_analyst`, `viewer`), unique `(organization_id, user_id)`. |
| 4 | `assets` | `id` (UUID) | `organization_id` | Endpoints/servers (`ip_address` INET, `criticality`, `status`, unique `(organization_id, hostname)`). |
| 5 | `agents` | `id` (UUID) | `organization_id` | Wazuh/Snort sensors (`agent_type`, `status`, unique `(organization_id, external_agent_id)`). |
| 6 | `security_events` | `id` (UUID) | `organization_id` | Normalized telemetry (`source`, `severity`, `mitre_technique`, `raw_payload` JSONB). |
| 7 | `correlation_rules` | `id` (UUID) | `organization_id` | Detection rules (`rule_query` JSONB, unique `(organization_id, name)`). |
| 8 | `alerts` | `id` (UUID) | `organization_id` | Triaged detections (`status` check, `ml_anomaly_score` between `0.0` and `1.0`). |
| 9 | `incidents` | `id` (UUID) | `organization_id` | Case records (`status` lifecycle check, unique `(organization_id, case_number)`). |
| 10 | `incident_alerts` | `id` (UUID) | `organization_id` | Many-to-many join between `incidents` and `alerts` (`uq_incident_alert`). |
| 11 | `incident_timeline` | `id` (UUID) | `organization_id` | Chronological IR steps linked to `incident_id` and `actor_id`. |
| 12 | `evidence_files` | `id` (UUID) | `organization_id` | Metadata pointing to private `evidence`/`reports` storage (`uq_evidence_storage_location`). |
| 13 | `evidence_hashes` | `id` (UUID) | `organization_id` | Cryptographic digests (`sha256`, `sha512`, `blake2b`) per `evidence_file_id`. |
| 14 | `chain_of_custody` | `id` (UUID) | `organization_id` | **Immutable** custody ledger (`trg_chain_of_custody_immutable` blocks UPDATE/DELETE). |
| 15 | `investigation_notes` | `id` (UUID) | `organization_id` | Analyst markdown/investigation notes attached to `incidents`. |
| 16 | `threat_indicators` | `id` (UUID) | `organization_id` | IOCs (`ipv4`, `ipv6`, `domain`, `url`, `sha256`, `md5`), `confidence` `0..100`. |
| 17 | `vulnerability_findings` | `id` (UUID) | `organization_id` | CVEs (`cvss_score` `0.0..10.0`, unique `(organization_id, asset_id, cve_id)`). |
| 18 | `scan_jobs` | `id` (UUID) | `organization_id` | Nmap & OWASP ZAP jobs (`tool`, `status`, `findings_summary` JSONB). |
| 19 | `ml_models` | `id` (UUID) | `organization_id` | Trained model registry (`algorithm`, `artifact_path`, unique `(organization_id, name, version)`). |
| 20 | `ml_predictions` | `id` (UUID) | `organization_id` | Inference outputs (`anomaly_score` `0..1`, `is_anomaly`, `feature_contributions`). |
| 21 | `notifications` | `id` (UUID) | `organization_id` | Per-operator realtime alerts (`recipient_id`, `is_read`, `read_at`). |
| 22 | `automation_workflows` | `id` (UUID) | `organization_id` | n8n SOAR playbooks (`trigger_event`, `is_enabled`, unique `(organization_id, name)`). |
| 23 | `report_records` | `id` (UUID) | `organization_id` | Generated PDF/JSON report index stored in private `reports` bucket. |
| 24 | `integration_settings` | `id` (UUID) | `organization_id` | Admin-only connector endpoints (`wazuh`, `snort`, `nmap`, `owasp_zap`, `n8n`, `slack`). |
| 25 | `audit_logs` | `id` (UUID) | `organization_id` | **Immutable** governance trail (`trg_audit_logs_immutable` blocks UPDATE/DELETE). |
| 26 | `forensic_cases` | `id` (UUID) | `organization_id` | Incident-linked forensic investigations with reconstructed timeline and report findings (`009`). |
| 27 | `evidence_access_logs` | `id` (UUID) | `organization_id` | **Immutable** evidence access and SHA-256 verification ledger (`009`). |
| 28 | `integration_sync_logs` | `id` (UUID) | `organization_id` | **Immutable** Wazuh & Snort synchronization run history and error diagnostics (`010`). |

---

## 3. RBAC Permissions Matrix

| Role | Users & Org Settings | Assets & Integrations | Alerts, Incidents, Scans & Evidence | Reports & Dashboards | Audit Logs |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `administrator` | Full CRUD | Full CRUD | Full CRUD | Read & Generate | Read (Org-scoped) |
| `soc_analyst` | Read co-members only | Read only | Investigate, Upload Evidence, Run Scans | Read & Generate | Read (Org-scoped) |
| `viewer` | Read self/org | Read only | Read only | Read only (signed download) | No access |
