-- ==============================================================================
-- CyberSentinel AI - 014 Phase 11 Performance Composite Indexes
-- Accelerates organization-scoped, dataset-isolated queries across SIEM alerts,
-- incidents, vulnerability findings, scan jobs, and report center history.
-- ==============================================================================

CREATE INDEX IF NOT EXISTS idx_report_records_org_filter_created
    ON public.report_records(organization_id, report_type, format, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_vuln_findings_org_mode_sev_discovered
    ON public.vulnerability_findings(organization_id, is_synthetic, severity, discovered_at DESC);

CREATE INDEX IF NOT EXISTS idx_scan_jobs_org_mode_created
    ON public.scan_jobs(organization_id, is_synthetic, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_alerts_org_mode_detected
    ON public.alerts(organization_id, is_synthetic, detected_at DESC);

CREATE INDEX IF NOT EXISTS idx_incidents_org_mode_created
    ON public.incidents(organization_id, is_synthetic, created_at DESC);
