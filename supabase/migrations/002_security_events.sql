-- ==============================================================================
-- CyberSentinel AI - 002 Security Events & Alert Correlation
-- ==============================================================================

-- 6. Security Events (Raw/Normalized Telemetry Stream)
CREATE TABLE IF NOT EXISTS public.security_events (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES public.organizations(id) ON DELETE CASCADE,
    asset_id UUID REFERENCES public.assets(id) ON DELETE SET NULL,
    agent_id UUID REFERENCES public.agents(id) ON DELETE SET NULL,
    source TEXT NOT NULL
        CHECK (source IN ('wazuh', 'snort', 'ml_engine', 'owasp_zap', 'nmap', 'syslog')),
    event_type TEXT NOT NULL,
    severity TEXT NOT NULL
        CHECK (severity IN ('info', 'low', 'medium', 'high', 'critical')),
    source_ip INET,
    destination_ip INET,
    mitre_tactic TEXT,
    mitre_technique TEXT,
    raw_payload JSONB NOT NULL DEFAULT '{}'::jsonb,
    occurred_at TIMESTAMPTZ NOT NULL DEFAULT TIMEZONE('utc', NOW()),
    ingested_at TIMESTAMPTZ NOT NULL DEFAULT TIMEZONE('utc', NOW())
);

-- 7. Correlation Rules
CREATE TABLE IF NOT EXISTS public.correlation_rules (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES public.organizations(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    description TEXT,
    rule_query JSONB NOT NULL DEFAULT '{}'::jsonb,
    severity TEXT NOT NULL
        CHECK (severity IN ('info', 'low', 'medium', 'high', 'critical')),
    mitre_technique TEXT,
    is_enabled BOOLEAN NOT NULL DEFAULT TRUE,
    created_by UUID REFERENCES public.profiles(id) ON DELETE SET NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT TIMEZONE('utc', NOW()),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT TIMEZONE('utc', NOW()),
    CONSTRAINT uq_correlation_rules_org_name UNIQUE (organization_id, name)
);

-- 8. Security Alerts
CREATE TABLE IF NOT EXISTS public.alerts (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES public.organizations(id) ON DELETE CASCADE,
    asset_id UUID REFERENCES public.assets(id) ON DELETE SET NULL,
    event_id UUID REFERENCES public.security_events(id) ON DELETE SET NULL,
    rule_id UUID REFERENCES public.correlation_rules(id) ON DELETE SET NULL,
    source TEXT NOT NULL
        CHECK (source IN ('wazuh', 'snort', 'ml_engine', 'owasp_zap', 'nmap')),
    title TEXT NOT NULL,
    description TEXT,
    severity TEXT NOT NULL
        CHECK (severity IN ('info', 'low', 'medium', 'high', 'critical')),
    status TEXT NOT NULL DEFAULT 'new'
        CHECK (status IN ('new', 'triaged', 'escalated', 'false_positive', 'resolved')),
    ml_anomaly_score DOUBLE PRECISION
        CHECK (ml_anomaly_score IS NULL OR (ml_anomaly_score >= 0.0 AND ml_anomaly_score <= 1.0)),
    assigned_to UUID REFERENCES public.profiles(id) ON DELETE SET NULL,
    detected_at TIMESTAMPTZ NOT NULL DEFAULT TIMEZONE('utc', NOW()),
    created_at TIMESTAMPTZ NOT NULL DEFAULT TIMEZONE('utc', NOW()),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT TIMEZONE('utc', NOW())
);

-- Indexes & Triggers
CREATE INDEX IF NOT EXISTS idx_security_events_org_occurred ON public.security_events(organization_id, occurred_at DESC);
CREATE INDEX IF NOT EXISTS idx_security_events_severity ON public.security_events(organization_id, severity);
CREATE INDEX IF NOT EXISTS idx_alerts_org_severity_detected ON public.alerts(organization_id, severity, detected_at DESC);
CREATE INDEX IF NOT EXISTS idx_alerts_org_status ON public.alerts(organization_id, status);

DROP TRIGGER IF EXISTS trg_correlation_rules_updated_at ON public.correlation_rules;
CREATE TRIGGER trg_correlation_rules_updated_at BEFORE UPDATE ON public.correlation_rules
    FOR EACH ROW EXECUTE FUNCTION public.set_updated_at();

DROP TRIGGER IF EXISTS trg_alerts_updated_at ON public.alerts;
CREATE TRIGGER trg_alerts_updated_at BEFORE UPDATE ON public.alerts
    FOR EACH ROW EXECUTE FUNCTION public.set_updated_at();
