-- ==============================================================================
-- CyberSentinel AI - 007 SIEM Event Normalization & Dataset Isolation
-- Extends public.security_events with full normalized SIEM fields,
-- deduplication hashing, and strict live vs imported vs synthetic separation.
-- ==============================================================================

ALTER TABLE public.security_events
    ADD COLUMN IF NOT EXISTS hostname TEXT,
    ADD COLUMN IF NOT EXISTS protocol TEXT,
    ADD COLUMN IF NOT EXISTS event_category TEXT,
    ADD COLUMN IF NOT EXISTS rule_id TEXT,
    ADD COLUMN IF NOT EXISTS description TEXT,
    ADD COLUMN IF NOT EXISTS raw_event_ref TEXT,
    ADD COLUMN IF NOT EXISTS dedup_hash TEXT,
    ADD COLUMN IF NOT EXISTS ingest_source_type TEXT NOT NULL DEFAULT 'live',
    ADD COLUMN IF NOT EXISTS is_synthetic BOOLEAN NOT NULL DEFAULT FALSE;

-- Update source check constraint to cover all supported ingestion adapters
ALTER TABLE public.security_events
    DROP CONSTRAINT IF EXISTS security_events_source_check;

ALTER TABLE public.security_events
    ADD CONSTRAINT security_events_source_check CHECK (
        source IN (
            'wazuh',
            'snort',
            'ml_engine',
            'owasp_zap',
            'nmap',
            'syslog',
            'windows_event',
            'linux_auth',
            'json_import',
            'csv_import',
            'synthetic'
        )
    );

ALTER TABLE public.security_events
    DROP CONSTRAINT IF EXISTS security_events_ingest_source_type_check;

ALTER TABLE public.security_events
    ADD CONSTRAINT security_events_ingest_source_type_check CHECK (
        ingest_source_type IN ('live', 'imported', 'synthetic')
    );

-- Enforce dataset isolation consistency
ALTER TABLE public.security_events
    DROP CONSTRAINT IF EXISTS security_events_synthetic_mode_check;

ALTER TABLE public.security_events
    ADD CONSTRAINT security_events_synthetic_mode_check CHECK (
        (is_synthetic = TRUE AND ingest_source_type = 'synthetic')
        OR (is_synthetic = FALSE AND ingest_source_type IN ('live', 'imported'))
    );

-- Organization-scoped deduplication index
CREATE UNIQUE INDEX IF NOT EXISTS uq_security_events_org_dedup
    ON public.security_events(organization_id, dedup_hash)
    WHERE dedup_hash IS NOT NULL;

-- Fast dataset-isolated query indexes
CREATE INDEX IF NOT EXISTS idx_security_events_org_mode_occurred
    ON public.security_events(organization_id, is_synthetic, ingest_source_type, occurred_at DESC);

CREATE INDEX IF NOT EXISTS idx_security_events_org_source
    ON public.security_events(organization_id, source);
