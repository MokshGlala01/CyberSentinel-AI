-- ==============================================================================
-- CyberSentinel AI - 008 Alert Correlation Engine & Incident Response Management
-- Extends correlation_rules, alerts, and incidents; adds defensive response
-- playbooks and human-gated simulated containment tracking with RLS.
-- ==============================================================================

-- 1. Extend Correlation Rules with Configurable Thresholds, Windows, Cooldown & Versioning
ALTER TABLE public.correlation_rules
    ADD COLUMN IF NOT EXISTS rule_type TEXT NOT NULL DEFAULT 'repeated_source',
    ADD COLUMN IF NOT EXISTS threshold INTEGER NOT NULL DEFAULT 3,
    ADD COLUMN IF NOT EXISTS time_window_seconds INTEGER NOT NULL DEFAULT 300,
    ADD COLUMN IF NOT EXISTS cooldown_seconds INTEGER NOT NULL DEFAULT 300,
    ADD COLUMN IF NOT EXISTS version INTEGER NOT NULL DEFAULT 1,
    ADD COLUMN IF NOT EXISTS auto_create_incident BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN IF NOT EXISTS incident_severity TEXT,
    ADD COLUMN IF NOT EXISTS playbook_key TEXT,
    ADD COLUMN IF NOT EXISTS last_triggered_at TIMESTAMPTZ;

ALTER TABLE public.correlation_rules
    DROP CONSTRAINT IF EXISTS correlation_rules_rule_type_check;
ALTER TABLE public.correlation_rules
    ADD CONSTRAINT correlation_rules_rule_type_check CHECK (
        rule_type IN (
            'failed_auth',
            'repeated_source',
            'file_integrity',
            'high_severity_sensor',
            'endpoint_suspicious'
        )
    );

ALTER TABLE public.correlation_rules
    DROP CONSTRAINT IF EXISTS correlation_rules_threshold_check;
ALTER TABLE public.correlation_rules
    ADD CONSTRAINT correlation_rules_threshold_check CHECK (threshold >= 1);

ALTER TABLE public.correlation_rules
    DROP CONSTRAINT IF EXISTS correlation_rules_window_check;
ALTER TABLE public.correlation_rules
    ADD CONSTRAINT correlation_rules_window_check CHECK (time_window_seconds >= 10);

ALTER TABLE public.correlation_rules
    DROP CONSTRAINT IF EXISTS correlation_rules_cooldown_check;
ALTER TABLE public.correlation_rules
    ADD CONSTRAINT correlation_rules_cooldown_check CHECK (cooldown_seconds >= 0);

ALTER TABLE public.correlation_rules
    DROP CONSTRAINT IF EXISTS correlation_rules_version_check;
ALTER TABLE public.correlation_rules
    ADD CONSTRAINT correlation_rules_version_check CHECK (version >= 1);

ALTER TABLE public.correlation_rules
    DROP CONSTRAINT IF EXISTS correlation_rules_incident_severity_check;
ALTER TABLE public.correlation_rules
    ADD CONSTRAINT correlation_rules_incident_severity_check CHECK (
        incident_severity IS NULL OR incident_severity IN ('low', 'medium', 'high', 'critical')
    );

-- 2. Extend Alerts for Correlation Deduplication, Scoring, Notes & False Positives
ALTER TABLE public.alerts
    ADD COLUMN IF NOT EXISTS alert_category TEXT NOT NULL DEFAULT 'security_detection',
    ADD COLUMN IF NOT EXISTS confidence_score DOUBLE PRECISION NOT NULL DEFAULT 0.75,
    ADD COLUMN IF NOT EXISTS rule_version INTEGER NOT NULL DEFAULT 1,
    ADD COLUMN IF NOT EXISTS dedup_key TEXT,
    ADD COLUMN IF NOT EXISTS linked_event_ids JSONB NOT NULL DEFAULT '[]'::jsonb,
    ADD COLUMN IF NOT EXISTS analyst_notes TEXT,
    ADD COLUMN IF NOT EXISTS is_false_positive BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN IF NOT EXISTS false_positive_reason TEXT,
    ADD COLUMN IF NOT EXISTS is_synthetic BOOLEAN NOT NULL DEFAULT FALSE;

ALTER TABLE public.alerts
    DROP CONSTRAINT IF EXISTS alerts_confidence_score_check;
ALTER TABLE public.alerts
    ADD CONSTRAINT alerts_confidence_score_check CHECK (
        confidence_score >= 0.0 AND confidence_score <= 1.0
    );

ALTER TABLE public.alerts
    DROP CONSTRAINT IF EXISTS alerts_source_check;
ALTER TABLE public.alerts
    ADD CONSTRAINT alerts_source_check CHECK (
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
            'synthetic',
            'correlation_engine'
        )
    );

CREATE INDEX IF NOT EXISTS idx_alerts_org_dedup_detected
    ON public.alerts(organization_id, dedup_key, detected_at DESC)
    WHERE dedup_key IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_alerts_org_category
    ON public.alerts(organization_id, alert_category);

-- 3. Upgrade Incident Lifecycle (New -> Triaged -> Investigating -> Containment Proposed -> Resolved -> Closed)
UPDATE public.incidents
SET status = CASE status
    WHEN 'open' THEN 'new'
    WHEN 'contained' THEN 'containment_proposed'
    WHEN 'eradicated' THEN 'resolved'
    ELSE status
END
WHERE status IN ('open', 'contained', 'eradicated');

ALTER TABLE public.incidents
    DROP CONSTRAINT IF EXISTS incidents_status_check;

ALTER TABLE public.incidents
    ALTER COLUMN status SET DEFAULT 'new';

ALTER TABLE public.incidents
    ADD CONSTRAINT incidents_status_check CHECK (
        status IN (
            'new',
            'triaged',
            'investigating',
            'containment_proposed',
            'resolved',
            'closed'
        )
    );

ALTER TABLE public.incidents
    ADD COLUMN IF NOT EXISTS source_alert_id UUID REFERENCES public.alerts(id) ON DELETE SET NULL,
    ADD COLUMN IF NOT EXISTS correlation_rule_id UUID REFERENCES public.correlation_rules(id) ON DELETE SET NULL,
    ADD COLUMN IF NOT EXISTS resolution_summary TEXT,
    ADD COLUMN IF NOT EXISTS post_incident_review TEXT,
    ADD COLUMN IF NOT EXISTS root_cause TEXT,
    ADD COLUMN IF NOT EXISTS lessons_learned TEXT,
    ADD COLUMN IF NOT EXISTS resolved_at TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS evidence_refs JSONB NOT NULL DEFAULT '[]'::jsonb,
    ADD COLUMN IF NOT EXISTS is_synthetic BOOLEAN NOT NULL DEFAULT FALSE;

CREATE INDEX IF NOT EXISTS idx_incidents_org_source_alert
    ON public.incidents(organization_id, source_alert_id);

-- 4. Defensive Response Playbooks Table
CREATE TABLE IF NOT EXISTS public.response_playbooks (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES public.organizations(id) ON DELETE CASCADE,
    playbook_key TEXT NOT NULL,
    name TEXT NOT NULL,
    category TEXT NOT NULL
        CHECK (
            category IN (
                'suspicious_authentication',
                'file_integrity',
                'phishing_indicators',
                'unusual_network_activity'
            )
        ),
    description TEXT NOT NULL,
    steps JSONB NOT NULL DEFAULT '[]'::jsonb,
    is_enabled BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT TIMEZONE('utc', NOW()),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT TIMEZONE('utc', NOW()),
    CONSTRAINT uq_response_playbooks_org_key UNIQUE (organization_id, playbook_key)
);

-- 5. Playbook & Simulated Containment Executions Table
CREATE TABLE IF NOT EXISTS public.playbook_executions (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES public.organizations(id) ON DELETE CASCADE,
    incident_id UUID NOT NULL REFERENCES public.incidents(id) ON DELETE CASCADE,
    playbook_id UUID REFERENCES public.response_playbooks(id) ON DELETE SET NULL,
    playbook_key TEXT NOT NULL,
    action_name TEXT NOT NULL,
    target TEXT,
    execution_mode TEXT NOT NULL DEFAULT 'simulated'
        CHECK (execution_mode IN ('simulated', 'approved_action')),
    status TEXT NOT NULL DEFAULT 'simulated_completed'
        CHECK (
            status IN (
                'simulated_completed',
                'pending_approval',
                'approved_executed',
                'rejected'
            )
        ),
    requires_human_approval BOOLEAN NOT NULL DEFAULT TRUE,
    approved_by UUID REFERENCES public.profiles(id) ON DELETE SET NULL,
    approved_at TIMESTAMPTZ,
    executed_by UUID REFERENCES public.profiles(id) ON DELETE SET NULL,
    result_summary TEXT NOT NULL,
    safety_notice TEXT NOT NULL DEFAULT 'Simulated containment only; no destructive or automatic host blocking executed.',
    created_at TIMESTAMPTZ NOT NULL DEFAULT TIMEZONE('utc', NOW())
);

CREATE INDEX IF NOT EXISTS idx_response_playbooks_org
    ON public.response_playbooks(organization_id, category);

CREATE INDEX IF NOT EXISTS idx_playbook_executions_incident
    ON public.playbook_executions(organization_id, incident_id, created_at DESC);

DROP TRIGGER IF EXISTS trg_response_playbooks_updated_at ON public.response_playbooks;
CREATE TRIGGER trg_response_playbooks_updated_at BEFORE UPDATE ON public.response_playbooks
    FOR EACH ROW EXECUTE FUNCTION public.set_updated_at();

-- 6. Row Level Security for Phase 5 Tables
ALTER TABLE public.response_playbooks ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.playbook_executions ENABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS response_playbooks_select ON public.response_playbooks;
CREATE POLICY response_playbooks_select ON public.response_playbooks
    FOR SELECT USING (public.is_org_member(organization_id));

DROP POLICY IF EXISTS response_playbooks_analyst_write ON public.response_playbooks;
CREATE POLICY response_playbooks_analyst_write ON public.response_playbooks FOR ALL
    USING (public.is_org_analyst(organization_id))
    WITH CHECK (public.is_org_analyst(organization_id));

DROP POLICY IF EXISTS playbook_executions_select ON public.playbook_executions;
CREATE POLICY playbook_executions_select ON public.playbook_executions
    FOR SELECT USING (public.is_org_member(organization_id));

DROP POLICY IF EXISTS playbook_executions_analyst_write ON public.playbook_executions;
CREATE POLICY playbook_executions_analyst_write ON public.playbook_executions FOR ALL
    USING (public.is_org_analyst(organization_id))
    WITH CHECK (public.is_org_analyst(organization_id));
