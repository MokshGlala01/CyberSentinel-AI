# CyberSentinel AI — Database Schema Plan

**Target Engine:** Supabase PostgreSQL (PostgreSQL 15+)  
**ORM / Access Layer:** SQLAlchemy 2.x (`backend/app/db/`) + Supabase PostgREST / Auth  
**Migration Baseline:** `supabase/migrations/0001_initial_schema.sql`

## 1. Entity Relationship Overview

```
auth.users (Supabase Auth)
    └── 1:1 ──▶ profiles (role, full_name)
                    ├── 1:N ──▶ incidents (assigned_to / created_by)
                    ├── 1:N ──▶ scan_jobs (initiated_by)
                    ├── 1:N ──▶ forensic_artifacts (collected_by)
                    └── 1:N ──▶ audit_logs (actor_id)

assets (hostname, ip_address, wazuh_agent_id, criticality)
    ├── 1:N ──▶ alerts (source, severity, ml_anomaly_score, raw_payload)
    └── 1:N ──▶ scan_jobs (tool, target, findings_summary)

incidents
    └── 1:N ──▶ forensic_artifacts (artifact_type, sha256_hash, chain_of_custody)
```

## 2. Core Tables

### `public.profiles`
Stores SOC operator metadata and RBAC roles synchronized with `auth.users`.
- `id` (`UUID`, PK, FK -> `auth.users.id`)
- `email` (`TEXT`, UNIQUE, NOT NULL)
- `full_name` (`TEXT`)
- `role` (`TEXT`, CHECK: `admin | soc_analyst | incident_responder | viewer`)
- `created_at`, `updated_at` (`TIMESTAMPTZ`)

### `public.assets`
Inventory of monitored endpoints, servers, and web applications.
- `id` (`UUID`, PK)
- `hostname` (`TEXT`, NOT NULL)
- `ip_address` (`INET`, NOT NULL)
- `os_family` (`TEXT`)
- `criticality` (`TEXT`: `low | medium | high | critical`)
- `wazuh_agent_id` (`TEXT`, UNIQUE)
- `status` (`TEXT`: `active | isolated | decommissioned`)

### `public.alerts`
Normalized security events ingested from Wazuh, Snort, ML anomaly engine, Nmap, and OWASP ZAP.
- `id` (`UUID`, PK)
- `asset_id` (`UUID`, FK -> `assets.id`)
- `source` (`TEXT`: `wazuh | snort | ml_engine | owasp_zap | nmap`)
- `title`, `description` (`TEXT`)
- `severity` (`TEXT`: `info | low | medium | high | critical`)
- `ml_anomaly_score` (`DOUBLE PRECISION`)
- `raw_payload` (`JSONB`)
- `status` (`TEXT`: `new | triaged | escalated | false_positive | resolved`)
- `detected_at`, `created_at` (`TIMESTAMPTZ`)

### `public.incidents`
Case management records created when alerts are escalated for investigation.
- `id` (`UUID`, PK)
- `title`, `summary` (`TEXT`)
- `severity` (`TEXT`: `low | medium | high | critical`)
- `status` (`TEXT`: `open | investigating | contained | eradicated | closed`)
- `assigned_to`, `created_by` (`UUID`, FK -> `profiles.id`)
- `created_at`, `updated_at`, `closed_at` (`TIMESTAMPTZ`)

### `public.forensic_artifacts`
Chain-of-custody tracking for PCAPs, memory dumps, disk images, logs, and ZAP reports.
- `id` (`UUID`, PK)
- `incident_id` (`UUID`, FK -> `incidents.id`)
- `artifact_type` (`TEXT`: `pcap | memory_dump | disk_image | log_bundle | zap_report`)
- `storage_path` (`TEXT`, NOT NULL)
- `sha256_hash` (`TEXT`, NOT NULL)
- `collected_by` (`UUID`, FK -> `profiles.id`)
- `chain_of_custody` (`JSONB`)
- `collected_at` (`TIMESTAMPTZ`)

### `public.scan_jobs`
Tracks Nmap reconnaissance and OWASP ZAP DAST scans initiated by authorized users.
- `id` (`UUID`, PK)
- `asset_id` (`UUID`, FK -> `assets.id`)
- `tool` (`TEXT`: `nmap | owasp_zap`)
- `target` (`TEXT`, NOT NULL)
- `status` (`TEXT`: `queued | running | completed | failed`)
- `initiated_by` (`UUID`, FK -> `profiles.id`)
- `findings_summary` (`JSONB`)

### `public.audit_logs`
Append-only operational audit trail for compliance and forensic accountability.
- `id` (`UUID`, PK)
- `actor_id` (`UUID`, FK -> `profiles.id`)
- `action`, `resource_type` (`TEXT`)
- `resource_id` (`UUID`)
- `metadata` (`JSONB`)
- `created_at` (`TIMESTAMPTZ`)

## 3. Row-Level Security (RLS) Plan (Phase 2)

- RLS is enabled on all 7 public tables in `0001_initial_schema.sql`.
- `viewer`: read-only access to sanitized alerts, assets, and incident summaries.
- `soc_analyst`: read/write on alerts, scan jobs, and incident triage.
- `incident_responder`: full incident containment, forensic artifact logging, and playbook triggers.
- `admin`: full administrative access including profile role management and audit review.
