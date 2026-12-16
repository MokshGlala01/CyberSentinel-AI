-- ==============================================================================
-- CyberSentinel AI - 010 Wazuh SIEM & Snort IDS Integration Sync Tracking
-- Adds append-only integration_sync_logs and optimizes agent & vulnerability
-- indexes for incremental sensor telemetry synchronization.
-- ==============================================================================

CREATE TABLE IF NOT EXISTS public.integration_sync_logs (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES public.organizations(id) ON DELETE CASCADE,
    provider TEXT NOT NULL
        CHECK (provider IN ('wazuh', 'snort', 'nmap', 'owasp_zap', 'n8n', 'slack')),
    sync_mode TEXT NOT NULL
        CHECK (sync_mode IN ('health_check', 'live_api', 'sample_fallback', 'manual_ingest')),
    status TEXT NOT NULL
        CHECK (status IN ('success', 'partial', 'error')),
    events_received INTEGER NOT NULL DEFAULT 0 CHECK (events_received >= 0),
    events_inserted INTEGER NOT NULL DEFAULT 0 CHECK (events_inserted >= 0),
    duplicates_skipped INTEGER NOT NULL DEFAULT 0 CHECK (duplicates_skipped >= 0),
    agents_synced INTEGER NOT NULL DEFAULT 0 CHECK (agents_synced >= 0),
    vulnerabilities_synced INTEGER NOT NULL DEFAULT 0 CHECK (vulnerabilities_synced >= 0),
    cursor_timestamp TIMESTAMPTZ,
    error_message TEXT,
    details JSONB NOT NULL DEFAULT '{}'::jsonb,
    triggered_by UUID REFERENCES public.profiles(id) ON DELETE SET NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT TIMEZONE('utc', NOW())
);

CREATE INDEX IF NOT EXISTS idx_integration_sync_logs_org_provider
    ON public.integration_sync_logs(organization_id, provider, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_agents_org_type_status
    ON public.agents(organization_id, agent_type, status);

CREATE INDEX IF NOT EXISTS idx_vulnerability_findings_org_discovered
    ON public.vulnerability_findings(organization_id, discovered_at DESC);

ALTER TABLE public.integration_sync_logs ENABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS integration_sync_logs_select ON public.integration_sync_logs;
CREATE POLICY integration_sync_logs_select ON public.integration_sync_logs
    FOR SELECT USING (public.is_org_member(organization_id));

DROP POLICY IF EXISTS integration_sync_logs_analyst_insert ON public.integration_sync_logs;
CREATE POLICY integration_sync_logs_analyst_insert ON public.integration_sync_logs
    FOR INSERT WITH CHECK (public.is_org_analyst(organization_id));

DROP TRIGGER IF EXISTS trg_integration_sync_logs_immutable ON public.integration_sync_logs;
CREATE TRIGGER trg_integration_sync_logs_immutable
    BEFORE UPDATE OR DELETE ON public.integration_sync_logs
    FOR EACH ROW EXECUTE FUNCTION public.prevent_immutable_modification();
