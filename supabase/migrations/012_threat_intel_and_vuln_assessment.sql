-- ==============================================================================
-- CyberSentinel AI - 012 Phase 9 Cyber Threat Intelligence & Vulnerability Assessment
-- Extends assets for ownership/authorization verification, adds threat_intel_lookups
-- cache/history ledger, extends threat_indicators, scan_jobs, and vulnerability_findings,
-- and adds vulnerability_assessment report_type + RLS policies.
-- ==============================================================================

-- 1. Authorized Asset Ownership & Target URL Fields
ALTER TABLE public.assets
    ADD COLUMN IF NOT EXISTS ownership_confirmed BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN IF NOT EXISTS authorization_confirmed BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN IF NOT EXISTS authorized_by UUID REFERENCES public.profiles(id) ON DELETE SET NULL,
    ADD COLUMN IF NOT EXISTS authorized_at TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS authorization_notes TEXT,
    ADD COLUMN IF NOT EXISTS target_url TEXT;

-- 2. Extend Threat Indicators (IOC Management & Categorization)
ALTER TABLE public.threat_indicators
    ADD COLUMN IF NOT EXISTS category TEXT NOT NULL DEFAULT 'malicious_host',
    ADD COLUMN IF NOT EXISTS mitre_tactic TEXT,
    ADD COLUMN IF NOT EXISTS mitre_technique TEXT,
    ADD COLUMN IF NOT EXISTS summary TEXT,
    ADD COLUMN IF NOT EXISTS enrichment_data JSONB NOT NULL DEFAULT '{}'::jsonb,
    ADD COLUMN IF NOT EXISTS is_synthetic BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN IF NOT EXISTS last_checked_at TIMESTAMPTZ;

CREATE INDEX IF NOT EXISTS idx_threat_indicators_org_synthetic
    ON public.threat_indicators(organization_id, is_synthetic, is_active, last_seen_at DESC);

-- 3. Threat Intelligence Lookup Cache & History Ledger
CREATE TABLE IF NOT EXISTS public.threat_intel_lookups (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES public.organizations(id) ON DELETE CASCADE,
    indicator_value TEXT NOT NULL,
    indicator_type TEXT NOT NULL
        CHECK (indicator_type IN ('ipv4', 'ipv6', 'domain', 'sha256', 'cve')),
    provider TEXT NOT NULL
        CHECK (provider IN ('virustotal', 'abuseipdb', 'nvd', 'mitre_attack')),
    status TEXT NOT NULL
        CHECK (status IN ('hit', 'clean', 'not_found', 'rate_limited', 'unconfigured', 'error')),
    risk_score DOUBLE PRECISION,
    severity TEXT,
    source_attribution TEXT,
    mitre_tactic TEXT,
    mitre_technique TEXT,
    summary TEXT,
    raw_summary JSONB NOT NULL DEFAULT '{}'::jsonb,
    cached_until TIMESTAMPTZ,
    is_synthetic BOOLEAN NOT NULL DEFAULT FALSE,
    looked_up_by UUID REFERENCES public.profiles(id) ON DELETE SET NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT TIMEZONE('utc', NOW())
);

CREATE INDEX IF NOT EXISTS idx_threat_intel_lookups_cache
    ON public.threat_intel_lookups(organization_id, provider, indicator_type, indicator_value, created_at DESC);

ALTER TABLE public.threat_intel_lookups ENABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS threat_intel_lookups_select ON public.threat_intel_lookups;
CREATE POLICY threat_intel_lookups_select ON public.threat_intel_lookups
    FOR SELECT USING (public.is_org_member(organization_id));

DROP POLICY IF EXISTS threat_intel_lookups_analyst_insert ON public.threat_intel_lookups;
CREATE POLICY threat_intel_lookups_analyst_insert ON public.threat_intel_lookups
    FOR INSERT WITH CHECK (public.is_org_analyst(organization_id));

-- 4. Extend Scan Jobs for Explicit Ownership/Approval Workflow & Safe Inspection Tools
ALTER TABLE public.scan_jobs
    DROP CONSTRAINT IF EXISTS scan_jobs_tool_check;
ALTER TABLE public.scan_jobs
    ADD CONSTRAINT scan_jobs_tool_check CHECK (
        tool IN ('nmap', 'owasp_zap', 'header_inspect', 'tls_inspect')
    );

ALTER TABLE public.scan_jobs
    ADD COLUMN IF NOT EXISTS authorization_status TEXT NOT NULL DEFAULT 'pending_approval'
        CHECK (authorization_status IN ('pending_approval', 'approved', 'rejected')),
    ADD COLUMN IF NOT EXISTS approved_by UUID REFERENCES public.profiles(id) ON DELETE SET NULL,
    ADD COLUMN IF NOT EXISTS approved_at TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS approval_notes TEXT,
    ADD COLUMN IF NOT EXISTS is_synthetic BOOLEAN NOT NULL DEFAULT FALSE;

-- 5. Extend Vulnerability Findings for Remediation, Classification & Port/Service Context
ALTER TABLE public.vulnerability_findings
    ALTER COLUMN package_name DROP NOT NULL,
    ALTER COLUMN cvss_score DROP NOT NULL;

ALTER TABLE public.vulnerability_findings
    DROP CONSTRAINT IF EXISTS vulnerability_findings_discovered_by_check;
ALTER TABLE public.vulnerability_findings
    ADD COLUMN IF NOT EXISTS scan_job_id UUID REFERENCES public.scan_jobs(id) ON DELETE SET NULL,
    ADD COLUMN IF NOT EXISTS title TEXT,
    ADD COLUMN IF NOT EXISTS description TEXT,
    ADD COLUMN IF NOT EXISTS remediation TEXT,
    ADD COLUMN IF NOT EXISTS port INTEGER,
    ADD COLUMN IF NOT EXISTS service_name TEXT,
    ADD COLUMN IF NOT EXISTS is_synthetic BOOLEAN NOT NULL DEFAULT FALSE;

ALTER TABLE public.report_records
    DROP CONSTRAINT IF EXISTS report_records_report_type_check;
ALTER TABLE public.report_records
    ADD CONSTRAINT report_records_report_type_check CHECK (
        report_type IN (
            'executive_posture',
            'incident_summary',
            'compliance_audit',
            'vulnerability_digest',
            'vulnerability_assessment',
            'forensic_investigation'
        )
    );
