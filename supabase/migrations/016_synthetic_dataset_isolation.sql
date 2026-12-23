-- ==============================================================================
-- CyberSentinel AI - 016 Organization-Scoped Synthetic Dataset Isolation
-- Non-destructive migration adding is_synthetic flags so Live and Synthetic
-- records remain strictly separated across every SOC module.
-- Never modifies existing live rows (DEFAULT FALSE) and preserves all RLS.
-- ==============================================================================

ALTER TABLE public.assets
    ADD COLUMN IF NOT EXISTS is_synthetic BOOLEAN NOT NULL DEFAULT FALSE;
CREATE INDEX IF NOT EXISTS idx_assets_org_synthetic
    ON public.assets(organization_id, is_synthetic);

ALTER TABLE public.agents
    ADD COLUMN IF NOT EXISTS is_synthetic BOOLEAN NOT NULL DEFAULT FALSE;
CREATE INDEX IF NOT EXISTS idx_agents_org_synthetic
    ON public.agents(organization_id, is_synthetic);

ALTER TABLE public.forensic_cases
    ADD COLUMN IF NOT EXISTS is_synthetic BOOLEAN NOT NULL DEFAULT FALSE;
CREATE INDEX IF NOT EXISTS idx_forensic_cases_org_synthetic
    ON public.forensic_cases(organization_id, is_synthetic);

ALTER TABLE public.evidence_files
    ADD COLUMN IF NOT EXISTS is_synthetic BOOLEAN NOT NULL DEFAULT FALSE;
CREATE INDEX IF NOT EXISTS idx_evidence_files_org_synthetic
    ON public.evidence_files(organization_id, is_synthetic);

ALTER TABLE public.ml_models
    ADD COLUMN IF NOT EXISTS is_synthetic BOOLEAN NOT NULL DEFAULT FALSE;

ALTER TABLE public.ml_predictions
    ADD COLUMN IF NOT EXISTS is_synthetic BOOLEAN NOT NULL DEFAULT FALSE;
CREATE INDEX IF NOT EXISTS idx_ml_predictions_org_synthetic
    ON public.ml_predictions(organization_id, is_synthetic);

ALTER TABLE public.notifications
    ADD COLUMN IF NOT EXISTS is_synthetic BOOLEAN NOT NULL DEFAULT FALSE;
CREATE INDEX IF NOT EXISTS idx_notifications_org_synthetic
    ON public.notifications(organization_id, is_synthetic);

ALTER TABLE public.automation_workflows
    ADD COLUMN IF NOT EXISTS is_synthetic BOOLEAN NOT NULL DEFAULT FALSE;

ALTER TABLE public.audit_logs
    ADD COLUMN IF NOT EXISTS is_synthetic BOOLEAN NOT NULL DEFAULT FALSE;
CREATE INDEX IF NOT EXISTS idx_audit_logs_org_synthetic
    ON public.audit_logs(organization_id, is_synthetic);
