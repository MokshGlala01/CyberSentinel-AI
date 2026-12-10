-- ==============================================================================
-- CyberSentinel AI - 005 ML, Threat Intelligence, Scanning & Automation
-- ==============================================================================

-- 18. Threat Indicators (IOCs)
CREATE TABLE IF NOT EXISTS public.threat_indicators (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES public.organizations(id) ON DELETE CASCADE,
    indicator_value TEXT NOT NULL,
    indicator_type TEXT NOT NULL
        CHECK (indicator_type IN ('ipv4', 'ipv6', 'domain', 'url', 'sha256', 'md5')),
    confidence INTEGER NOT NULL DEFAULT 75 CHECK (confidence >= 0 AND confidence <= 100),
    threat_actor TEXT,
    source TEXT NOT NULL,
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    first_seen_at TIMESTAMPTZ NOT NULL DEFAULT TIMEZONE('utc', NOW()),
    last_seen_at TIMESTAMPTZ NOT NULL DEFAULT TIMEZONE('utc', NOW()),
    created_at TIMESTAMPTZ NOT NULL DEFAULT TIMEZONE('utc', NOW()),
    CONSTRAINT uq_threat_indicator UNIQUE (organization_id, indicator_type, indicator_value)
);

-- 19. Vulnerability Findings
CREATE TABLE IF NOT EXISTS public.vulnerability_findings (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES public.organizations(id) ON DELETE CASCADE,
    asset_id UUID REFERENCES public.assets(id) ON DELETE CASCADE,
    cve_id TEXT NOT NULL,
    package_name TEXT NOT NULL,
    cvss_score NUMERIC(3, 1) NOT NULL CHECK (cvss_score >= 0.0 AND cvss_score <= 10.0),
    severity TEXT NOT NULL
        CHECK (severity IN ('info', 'low', 'medium', 'high', 'critical')),
    status TEXT NOT NULL DEFAULT 'open'
        CHECK (status IN ('open', 'patching', 'mitigated', 'accepted_risk')),
    discovered_by TEXT NOT NULL DEFAULT 'owasp_zap',
    discovered_at TIMESTAMPTZ NOT NULL DEFAULT TIMEZONE('utc', NOW()),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT TIMEZONE('utc', NOW()),
    CONSTRAINT uq_vuln_asset_cve UNIQUE (organization_id, asset_id, cve_id)
);

-- 20. Active Scan Jobs (Nmap / OWASP ZAP)
CREATE TABLE IF NOT EXISTS public.scan_jobs (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES public.organizations(id) ON DELETE CASCADE,
    asset_id UUID REFERENCES public.assets(id) ON DELETE SET NULL,
    tool TEXT NOT NULL CHECK (tool IN ('nmap', 'owasp_zap')),
    target TEXT NOT NULL,
    profile TEXT NOT NULL DEFAULT 'default',
    status TEXT NOT NULL DEFAULT 'queued'
        CHECK (status IN ('queued', 'running', 'completed', 'failed', 'cancelled')),
    initiated_by UUID REFERENCES public.profiles(id) ON DELETE SET NULL,
    findings_count INTEGER NOT NULL DEFAULT 0 CHECK (findings_count >= 0),
    findings_summary JSONB NOT NULL DEFAULT '{}'::jsonb,
    started_at TIMESTAMPTZ,
    completed_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT TIMEZONE('utc', NOW())
);

-- 21. ML Models Registry
CREATE TABLE IF NOT EXISTS public.ml_models (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES public.organizations(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    version TEXT NOT NULL,
    algorithm TEXT NOT NULL DEFAULT 'IsolationForest',
    artifact_path TEXT NOT NULL,
    metrics JSONB NOT NULL DEFAULT '{}'::jsonb,
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    trained_at TIMESTAMPTZ NOT NULL DEFAULT TIMEZONE('utc', NOW()),
    created_at TIMESTAMPTZ NOT NULL DEFAULT TIMEZONE('utc', NOW()),
    CONSTRAINT uq_ml_model_org_ver UNIQUE (organization_id, name, version)
);

-- 22. ML Predictions
CREATE TABLE IF NOT EXISTS public.ml_predictions (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES public.organizations(id) ON DELETE CASCADE,
    model_id UUID NOT NULL REFERENCES public.ml_models(id) ON DELETE CASCADE,
    event_id UUID REFERENCES public.security_events(id) ON DELETE CASCADE,
    anomaly_score DOUBLE PRECISION NOT NULL CHECK (anomaly_score >= 0.0 AND anomaly_score <= 1.0),
    is_anomaly BOOLEAN NOT NULL,
    feature_contributions JSONB NOT NULL DEFAULT '{}'::jsonb,
    predicted_at TIMESTAMPTZ NOT NULL DEFAULT TIMEZONE('utc', NOW())
);

-- 23. Operator Notifications
CREATE TABLE IF NOT EXISTS public.notifications (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES public.organizations(id) ON DELETE CASCADE,
    recipient_id UUID REFERENCES public.profiles(id) ON DELETE CASCADE,
    title TEXT NOT NULL,
    message TEXT NOT NULL,
    severity TEXT NOT NULL DEFAULT 'info'
        CHECK (severity IN ('info', 'low', 'medium', 'high', 'critical')),
    link_path TEXT,
    is_read BOOLEAN NOT NULL DEFAULT FALSE,
    read_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT TIMEZONE('utc', NOW())
);

-- 24. SOAR Automation Workflows (n8n)
CREATE TABLE IF NOT EXISTS public.automation_workflows (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES public.organizations(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    n8n_workflow_id TEXT,
    trigger_event TEXT NOT NULL,
    is_enabled BOOLEAN NOT NULL DEFAULT TRUE,
    config JSONB NOT NULL DEFAULT '{}'::jsonb,
    last_run_at TIMESTAMPTZ,
    created_by UUID REFERENCES public.profiles(id) ON DELETE SET NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT TIMEZONE('utc', NOW()),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT TIMEZONE('utc', NOW()),
    CONSTRAINT uq_automation_org_name UNIQUE (organization_id, name)
);

-- 25. Integration Settings (Admin Managed)
CREATE TABLE IF NOT EXISTS public.integration_settings (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES public.organizations(id) ON DELETE CASCADE,
    provider TEXT NOT NULL
        CHECK (provider IN ('wazuh', 'snort', 'nmap', 'owasp_zap', 'n8n', 'slack')),
    endpoint_url TEXT,
    is_enabled BOOLEAN NOT NULL DEFAULT FALSE,
    config JSONB NOT NULL DEFAULT '{}'::jsonb,
    updated_by UUID REFERENCES public.profiles(id) ON DELETE SET NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT TIMEZONE('utc', NOW()),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT TIMEZONE('utc', NOW()),
    CONSTRAINT uq_integration_org_provider UNIQUE (organization_id, provider)
);

-- Indexes & Triggers
CREATE INDEX IF NOT EXISTS idx_threat_indicators_org ON public.threat_indicators(organization_id, is_active);
CREATE INDEX IF NOT EXISTS idx_vuln_org_severity ON public.vulnerability_findings(organization_id, severity, status);
CREATE INDEX IF NOT EXISTS idx_scan_jobs_org_status ON public.scan_jobs(organization_id, status, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_ml_predictions_org ON public.ml_predictions(organization_id, is_anomaly, predicted_at DESC);
CREATE INDEX IF NOT EXISTS idx_notifications_recipient ON public.notifications(recipient_id, is_read, created_at DESC);

DROP TRIGGER IF EXISTS trg_vulnerability_findings_updated_at ON public.vulnerability_findings;
CREATE TRIGGER trg_vulnerability_findings_updated_at BEFORE UPDATE ON public.vulnerability_findings
    FOR EACH ROW EXECUTE FUNCTION public.set_updated_at();

DROP TRIGGER IF EXISTS trg_automation_workflows_updated_at ON public.automation_workflows;
CREATE TRIGGER trg_automation_workflows_updated_at BEFORE UPDATE ON public.automation_workflows
    FOR EACH ROW EXECUTE FUNCTION public.set_updated_at();

DROP TRIGGER IF EXISTS trg_integration_settings_updated_at ON public.integration_settings;
CREATE TRIGGER trg_integration_settings_updated_at BEFORE UPDATE ON public.integration_settings
    FOR EACH ROW EXECUTE FUNCTION public.set_updated_at();
