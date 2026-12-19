-- ==============================================================================
-- CyberSentinel AI - 013 Phase 10 AI Assistant, n8n Automation & Report Center
-- Adds ai_messages, automation_executions, extends report_records for all 7
-- report types + CSV exports + summary previews, and enforces RLS policies.
-- ==============================================================================

-- 1. AI Assistant Conversation History (Organization & User Isolated)
CREATE TABLE IF NOT EXISTS public.ai_messages (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES public.organizations(id) ON DELETE CASCADE,
    user_id UUID REFERENCES public.profiles(id) ON DELETE SET NULL,
    role TEXT NOT NULL CHECK (role IN ('user', 'assistant')),
    content TEXT NOT NULL,
    provider TEXT NOT NULL DEFAULT 'rule_based'
        CHECK (provider IN ('gemini', 'rule_based')),
    model_name TEXT,
    redactions_applied INTEGER NOT NULL DEFAULT 0,
    prompt_injection_flagged BOOLEAN NOT NULL DEFAULT FALSE,
    context_summary JSONB NOT NULL DEFAULT '{}'::jsonb,
    is_synthetic BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT TIMEZONE('utc', NOW())
);

CREATE INDEX IF NOT EXISTS idx_ai_messages_org_user_created
    ON public.ai_messages(organization_id, user_id, created_at ASC);

ALTER TABLE public.ai_messages ENABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS ai_messages_select ON public.ai_messages;
CREATE POLICY ai_messages_select ON public.ai_messages
    FOR SELECT USING (
        public.is_org_member(organization_id)
        AND (user_id = auth.uid() OR public.is_org_admin(organization_id))
    );

DROP POLICY IF EXISTS ai_messages_insert ON public.ai_messages;
CREATE POLICY ai_messages_insert ON public.ai_messages
    FOR INSERT WITH CHECK (
        public.is_org_member(organization_id)
        AND user_id = auth.uid()
    );

DROP POLICY IF EXISTS ai_messages_delete ON public.ai_messages;
CREATE POLICY ai_messages_delete ON public.ai_messages
    FOR DELETE USING (
        public.is_org_member(organization_id)
        AND (user_id = auth.uid() OR public.is_org_admin(organization_id))
    );

-- 2. n8n Automation Execution & Notification Delivery Log
CREATE TABLE IF NOT EXISTS public.automation_executions (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES public.organizations(id) ON DELETE CASCADE,
    workflow_id UUID REFERENCES public.automation_workflows(id) ON DELETE SET NULL,
    workflow_name TEXT NOT NULL,
    event_type TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    channel TEXT NOT NULL DEFAULT 'n8n_webhook'
        CHECK (channel IN ('n8n_webhook', 'smtp', 'whatsapp', 'in_app')),
    status TEXT NOT NULL DEFAULT 'delivered'
        CHECK (status IN ('pending', 'delivered', 'failed', 'retrying', 'skipped', 'rate_limited')),
    signature_verified BOOLEAN NOT NULL DEFAULT FALSE,
    retry_count INTEGER NOT NULL DEFAULT 0,
    http_status INTEGER,
    payload_summary JSONB NOT NULL DEFAULT '{}'::jsonb,
    error_message TEXT,
    is_synthetic BOOLEAN NOT NULL DEFAULT FALSE,
    executed_by UUID REFERENCES public.profiles(id) ON DELETE SET NULL,
    delivered_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT TIMEZONE('utc', NOW()),
    CONSTRAINT uq_automation_exec_idempotency UNIQUE (organization_id, idempotency_key, channel)
);

CREATE INDEX IF NOT EXISTS idx_automation_exec_org_created
    ON public.automation_executions(organization_id, created_at DESC);

ALTER TABLE public.automation_executions ENABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS automation_executions_select ON public.automation_executions;
CREATE POLICY automation_executions_select ON public.automation_executions
    FOR SELECT USING (public.is_org_member(organization_id));

DROP POLICY IF EXISTS automation_executions_insert ON public.automation_executions;
CREATE POLICY automation_executions_insert ON public.automation_executions
    FOR INSERT WITH CHECK (public.is_org_analyst(organization_id));

-- 3. Extend Report Records for All 7 Phase 10 Report Types + CSV + Preview Summary
ALTER TABLE public.report_records
    ADD COLUMN IF NOT EXISTS report_code TEXT,
    ADD COLUMN IF NOT EXISTS format TEXT NOT NULL DEFAULT 'pdf'
        CHECK (format IN ('pdf', 'csv')),
    ADD COLUMN IF NOT EXISTS is_synthetic BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN IF NOT EXISTS summary_json JSONB NOT NULL DEFAULT '{}'::jsonb;

ALTER TABLE public.report_records
    DROP CONSTRAINT IF EXISTS report_records_report_type_check;

ALTER TABLE public.report_records
    ADD CONSTRAINT report_records_report_type_check CHECK (
        report_type IN (
            'daily_security',
            'weekly_security',
            'incident_response',
            'forensic_investigation',
            'vulnerability_assessment',
            'ml_evaluation',
            'executive_posture',
            'incident_summary',
            'compliance_audit',
            'vulnerability_digest'
        )
    );
