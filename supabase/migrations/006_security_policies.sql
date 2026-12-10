-- ==============================================================================
-- CyberSentinel AI - 006 Security Policies, RLS, Storage & Realtime
-- ==============================================================================

-- 1. Automatic Profile Creation on Supabase Auth Signup
-- Note: Never assigns elevated organization roles from client metadata.
CREATE OR REPLACE FUNCTION public.handle_new_user()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
BEGIN
    INSERT INTO public.profiles (id, email, full_name)
    VALUES (
        NEW.id,
        COALESCE(NEW.email, ''),
        COALESCE(NEW.raw_user_meta_data ->> 'full_name', '')
    )
    ON CONFLICT (id) DO UPDATE
        SET email = EXCLUDED.email,
            full_name = COALESCE(NULLIF(EXCLUDED.full_name, ''), public.profiles.full_name);
    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS on_auth_user_created ON auth.users;
CREATE TRIGGER on_auth_user_created
    AFTER INSERT ON auth.users
    FOR EACH ROW EXECUTE FUNCTION public.handle_new_user();

-- 2. Multi-Tenant RBAC Helper Functions
CREATE OR REPLACE FUNCTION public.is_org_member(p_org_id UUID)
RETURNS BOOLEAN
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = public
AS $$
    SELECT EXISTS (
        SELECT 1
        FROM public.organization_members om
        WHERE om.organization_id = p_org_id
          AND om.user_id = auth.uid()
    );
$$;

CREATE OR REPLACE FUNCTION public.has_org_role(p_org_id UUID, p_roles TEXT[])
RETURNS BOOLEAN
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = public
AS $$
    SELECT EXISTS (
        SELECT 1
        FROM public.organization_members om
        WHERE om.organization_id = p_org_id
          AND om.user_id = auth.uid()
          AND om.role = ANY (p_roles)
    );
$$;

CREATE OR REPLACE FUNCTION public.is_org_admin(p_org_id UUID)
RETURNS BOOLEAN
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = public
AS $$
    SELECT public.has_org_role(p_org_id, ARRAY['administrator']);
$$;

CREATE OR REPLACE FUNCTION public.is_org_analyst(p_org_id UUID)
RETURNS BOOLEAN
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = public
AS $$
    SELECT public.has_org_role(p_org_id, ARRAY['administrator', 'soc_analyst']);
$$;

-- 3. Enable Row Level Security Across All 25 Tables
ALTER TABLE public.organizations ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.profiles ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.organization_members ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.assets ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.agents ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.security_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.correlation_rules ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.alerts ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.incidents ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.incident_alerts ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.incident_timeline ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.evidence_files ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.evidence_hashes ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.chain_of_custody ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.investigation_notes ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.threat_indicators ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.vulnerability_findings ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.scan_jobs ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.ml_models ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.ml_predictions ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.notifications ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.automation_workflows ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.report_records ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.integration_settings ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.audit_logs ENABLE ROW LEVEL SECURITY;

-- 4. Organizations & Profiles Policies
DROP POLICY IF EXISTS org_select_member ON public.organizations;
CREATE POLICY org_select_member ON public.organizations
    FOR SELECT USING (public.is_org_member(id));

DROP POLICY IF EXISTS org_update_admin ON public.organizations;
CREATE POLICY org_update_admin ON public.organizations
    FOR UPDATE USING (public.is_org_admin(id))
    WITH CHECK (public.is_org_admin(id));

DROP POLICY IF EXISTS profiles_select_self_or_comember ON public.profiles;
CREATE POLICY profiles_select_self_or_comember ON public.profiles
    FOR SELECT USING (
        id = auth.uid()
        OR EXISTS (
            SELECT 1
            FROM public.organization_members m1
            JOIN public.organization_members m2 ON m1.organization_id = m2.organization_id
            WHERE m1.user_id = auth.uid()
              AND m2.user_id = public.profiles.id
        )
    );

DROP POLICY IF EXISTS profiles_update_self ON public.profiles;
CREATE POLICY profiles_update_self ON public.profiles
    FOR UPDATE USING (id = auth.uid())
    WITH CHECK (
        id = auth.uid()
        AND (
            default_organization_id IS NULL
            OR public.is_org_member(default_organization_id)
        )
    );

-- 5. Organization Members Policies (Admin-only mutations prevent privilege escalation)
DROP POLICY IF EXISTS org_members_select_member ON public.organization_members;
CREATE POLICY org_members_select_member ON public.organization_members
    FOR SELECT USING (public.is_org_member(organization_id));

DROP POLICY IF EXISTS org_members_insert_admin ON public.organization_members;
CREATE POLICY org_members_insert_admin ON public.organization_members
    FOR INSERT WITH CHECK (public.is_org_admin(organization_id));

DROP POLICY IF EXISTS org_members_update_admin ON public.organization_members;
CREATE POLICY org_members_update_admin ON public.organization_members
    FOR UPDATE USING (public.is_org_admin(organization_id))
    WITH CHECK (public.is_org_admin(organization_id));

DROP POLICY IF EXISTS org_members_delete_admin ON public.organization_members;
CREATE POLICY org_members_delete_admin ON public.organization_members
    FOR DELETE USING (public.is_org_admin(organization_id));

-- 6. Admin-Managed Tables
DROP POLICY IF EXISTS assets_select ON public.assets;
CREATE POLICY assets_select ON public.assets FOR SELECT USING (public.is_org_member(organization_id));
DROP POLICY IF EXISTS assets_admin_write ON public.assets;
CREATE POLICY assets_admin_write ON public.assets FOR ALL
    USING (public.is_org_admin(organization_id))
    WITH CHECK (public.is_org_admin(organization_id));

DROP POLICY IF EXISTS agents_select ON public.agents;
CREATE POLICY agents_select ON public.agents FOR SELECT USING (public.is_org_member(organization_id));
DROP POLICY IF EXISTS agents_admin_write ON public.agents;
CREATE POLICY agents_admin_write ON public.agents FOR ALL
    USING (public.is_org_admin(organization_id))
    WITH CHECK (public.is_org_admin(organization_id));

DROP POLICY IF EXISTS integration_settings_select ON public.integration_settings;
CREATE POLICY integration_settings_select ON public.integration_settings
    FOR SELECT USING (public.is_org_member(organization_id));
DROP POLICY IF EXISTS integration_settings_admin_write ON public.integration_settings;
CREATE POLICY integration_settings_admin_write ON public.integration_settings FOR ALL
    USING (public.is_org_admin(organization_id))
    WITH CHECK (public.is_org_admin(organization_id));

DROP POLICY IF EXISTS ml_models_select ON public.ml_models;
CREATE POLICY ml_models_select ON public.ml_models
    FOR SELECT USING (public.is_org_member(organization_id));
DROP POLICY IF EXISTS ml_models_admin_write ON public.ml_models;
CREATE POLICY ml_models_admin_write ON public.ml_models FOR ALL
    USING (public.is_org_admin(organization_id))
    WITH CHECK (public.is_org_admin(organization_id));

DROP POLICY IF EXISTS automation_workflows_select ON public.automation_workflows;
CREATE POLICY automation_workflows_select ON public.automation_workflows
    FOR SELECT USING (public.is_org_member(organization_id));
DROP POLICY IF EXISTS automation_workflows_admin_write ON public.automation_workflows;
CREATE POLICY automation_workflows_admin_write ON public.automation_workflows FOR ALL
    USING (public.is_org_admin(organization_id))
    WITH CHECK (public.is_org_admin(organization_id));

-- 7. SOC Analyst Operational Tables
DROP POLICY IF EXISTS correlation_rules_select ON public.correlation_rules;
CREATE POLICY correlation_rules_select ON public.correlation_rules
    FOR SELECT USING (public.is_org_member(organization_id));
DROP POLICY IF EXISTS correlation_rules_analyst_write ON public.correlation_rules;
CREATE POLICY correlation_rules_analyst_write ON public.correlation_rules FOR ALL
    USING (public.is_org_analyst(organization_id))
    WITH CHECK (public.is_org_analyst(organization_id));

DROP POLICY IF EXISTS security_events_select ON public.security_events;
CREATE POLICY security_events_select ON public.security_events
    FOR SELECT USING (public.is_org_member(organization_id));
DROP POLICY IF EXISTS security_events_analyst_insert ON public.security_events;
CREATE POLICY security_events_analyst_insert ON public.security_events
    FOR INSERT WITH CHECK (public.is_org_analyst(organization_id));

DROP POLICY IF EXISTS alerts_select ON public.alerts;
CREATE POLICY alerts_select ON public.alerts FOR SELECT USING (public.is_org_member(organization_id));
DROP POLICY IF EXISTS alerts_analyst_write ON public.alerts;
CREATE POLICY alerts_analyst_write ON public.alerts FOR ALL
    USING (public.is_org_analyst(organization_id))
    WITH CHECK (public.is_org_analyst(organization_id));

DROP POLICY IF EXISTS incidents_select ON public.incidents;
CREATE POLICY incidents_select ON public.incidents FOR SELECT USING (public.is_org_member(organization_id));
DROP POLICY IF EXISTS incidents_analyst_write ON public.incidents;
CREATE POLICY incidents_analyst_write ON public.incidents FOR ALL
    USING (public.is_org_analyst(organization_id))
    WITH CHECK (public.is_org_analyst(organization_id));

DROP POLICY IF EXISTS incident_alerts_select ON public.incident_alerts;
CREATE POLICY incident_alerts_select ON public.incident_alerts
    FOR SELECT USING (public.is_org_member(organization_id));
DROP POLICY IF EXISTS incident_alerts_analyst_write ON public.incident_alerts;
CREATE POLICY incident_alerts_analyst_write ON public.incident_alerts FOR ALL
    USING (public.is_org_analyst(organization_id))
    WITH CHECK (public.is_org_analyst(organization_id));

DROP POLICY IF EXISTS incident_timeline_select ON public.incident_timeline;
CREATE POLICY incident_timeline_select ON public.incident_timeline
    FOR SELECT USING (public.is_org_member(organization_id));
DROP POLICY IF EXISTS incident_timeline_analyst_insert ON public.incident_timeline;
CREATE POLICY incident_timeline_analyst_insert ON public.incident_timeline
    FOR INSERT WITH CHECK (public.is_org_analyst(organization_id));

DROP POLICY IF EXISTS evidence_files_select ON public.evidence_files;
CREATE POLICY evidence_files_select ON public.evidence_files
    FOR SELECT USING (public.is_org_member(organization_id));
DROP POLICY IF EXISTS evidence_files_analyst_write ON public.evidence_files;
CREATE POLICY evidence_files_analyst_write ON public.evidence_files FOR ALL
    USING (public.is_org_analyst(organization_id))
    WITH CHECK (public.is_org_analyst(organization_id));

DROP POLICY IF EXISTS evidence_hashes_select ON public.evidence_hashes;
CREATE POLICY evidence_hashes_select ON public.evidence_hashes
    FOR SELECT USING (public.is_org_member(organization_id));
DROP POLICY IF EXISTS evidence_hashes_analyst_insert ON public.evidence_hashes;
CREATE POLICY evidence_hashes_analyst_insert ON public.evidence_hashes
    FOR INSERT WITH CHECK (public.is_org_analyst(organization_id));

DROP POLICY IF EXISTS chain_of_custody_select ON public.chain_of_custody;
CREATE POLICY chain_of_custody_select ON public.chain_of_custody
    FOR SELECT USING (public.is_org_member(organization_id));
DROP POLICY IF EXISTS chain_of_custody_analyst_insert ON public.chain_of_custody;
CREATE POLICY chain_of_custody_analyst_insert ON public.chain_of_custody
    FOR INSERT WITH CHECK (public.is_org_analyst(organization_id));

DROP POLICY IF EXISTS investigation_notes_select ON public.investigation_notes;
CREATE POLICY investigation_notes_select ON public.investigation_notes
    FOR SELECT USING (public.is_org_member(organization_id));
DROP POLICY IF EXISTS investigation_notes_analyst_write ON public.investigation_notes;
CREATE POLICY investigation_notes_analyst_write ON public.investigation_notes FOR ALL
    USING (public.is_org_analyst(organization_id))
    WITH CHECK (public.is_org_analyst(organization_id));

DROP POLICY IF EXISTS threat_indicators_select ON public.threat_indicators;
CREATE POLICY threat_indicators_select ON public.threat_indicators
    FOR SELECT USING (public.is_org_member(organization_id));
DROP POLICY IF EXISTS threat_indicators_analyst_write ON public.threat_indicators;
CREATE POLICY threat_indicators_analyst_write ON public.threat_indicators FOR ALL
    USING (public.is_org_analyst(organization_id))
    WITH CHECK (public.is_org_analyst(organization_id));

DROP POLICY IF EXISTS vulnerability_findings_select ON public.vulnerability_findings;
CREATE POLICY vulnerability_findings_select ON public.vulnerability_findings
    FOR SELECT USING (public.is_org_member(organization_id));
DROP POLICY IF EXISTS vulnerability_findings_analyst_write ON public.vulnerability_findings;
CREATE POLICY vulnerability_findings_analyst_write ON public.vulnerability_findings FOR ALL
    USING (public.is_org_analyst(organization_id))
    WITH CHECK (public.is_org_analyst(organization_id));

DROP POLICY IF EXISTS scan_jobs_select ON public.scan_jobs;
CREATE POLICY scan_jobs_select ON public.scan_jobs
    FOR SELECT USING (public.is_org_member(organization_id));
DROP POLICY IF EXISTS scan_jobs_analyst_write ON public.scan_jobs;
CREATE POLICY scan_jobs_analyst_write ON public.scan_jobs FOR ALL
    USING (public.is_org_analyst(organization_id))
    WITH CHECK (public.is_org_analyst(organization_id));

DROP POLICY IF EXISTS ml_predictions_select ON public.ml_predictions;
CREATE POLICY ml_predictions_select ON public.ml_predictions
    FOR SELECT USING (public.is_org_member(organization_id));
DROP POLICY IF EXISTS ml_predictions_analyst_insert ON public.ml_predictions;
CREATE POLICY ml_predictions_analyst_insert ON public.ml_predictions
    FOR INSERT WITH CHECK (public.is_org_analyst(organization_id));

DROP POLICY IF EXISTS report_records_select ON public.report_records;
CREATE POLICY report_records_select ON public.report_records
    FOR SELECT USING (public.is_org_member(organization_id));
DROP POLICY IF EXISTS report_records_analyst_write ON public.report_records;
CREATE POLICY report_records_analyst_write ON public.report_records FOR ALL
    USING (public.is_org_analyst(organization_id))
    WITH CHECK (public.is_org_analyst(organization_id));

-- 8. Notifications & Audit Logs
DROP POLICY IF EXISTS notifications_select_recipient ON public.notifications;
CREATE POLICY notifications_select_recipient ON public.notifications
    FOR SELECT USING (
        public.is_org_member(organization_id)
        AND (recipient_id IS NULL OR recipient_id = auth.uid())
    );
DROP POLICY IF EXISTS notifications_update_recipient ON public.notifications;
CREATE POLICY notifications_update_recipient ON public.notifications
    FOR UPDATE USING (
        public.is_org_member(organization_id)
        AND recipient_id = auth.uid()
    )
    WITH CHECK (
        public.is_org_member(organization_id)
        AND recipient_id = auth.uid()
    );

DROP POLICY IF EXISTS audit_logs_select_analyst_or_admin ON public.audit_logs;
CREATE POLICY audit_logs_select_analyst_or_admin ON public.audit_logs
    FOR SELECT USING (public.is_org_analyst(organization_id));

DROP POLICY IF EXISTS audit_logs_insert_member ON public.audit_logs;
CREATE POLICY audit_logs_insert_member ON public.audit_logs
    FOR INSERT WITH CHECK (
        public.is_org_member(organization_id)
        AND (actor_id IS NULL OR actor_id = auth.uid())
    );

-- 9. Private Storage Buckets & Policies
INSERT INTO storage.buckets (id, name, public, file_size_limit)
VALUES
    ('evidence', 'evidence', FALSE, 104857600),
    ('reports', 'reports', FALSE, 26214400)
ON CONFLICT (id) DO UPDATE
    SET public = FALSE,
        file_size_limit = EXCLUDED.file_size_limit;

CREATE OR REPLACE FUNCTION public.storage_org_uuid(obj_name TEXT)
RETURNS UUID
LANGUAGE plpgsql
IMMUTABLE
AS $$
DECLARE
    first_segment TEXT;
BEGIN
    first_segment := (storage.foldername(obj_name))[1];
    IF first_segment IS NULL
       OR first_segment !~ '^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$' THEN
        RETURN NULL;
    END IF;
    RETURN first_segment::uuid;
END;
$$;

DROP POLICY IF EXISTS evidence_bucket_read ON storage.objects;
CREATE POLICY evidence_bucket_read ON storage.objects
    FOR SELECT
    TO authenticated
    USING (
        bucket_id = 'evidence'
        AND public.is_org_member(public.storage_org_uuid(name))
    );

DROP POLICY IF EXISTS evidence_bucket_insert ON storage.objects;
CREATE POLICY evidence_bucket_insert ON storage.objects
    FOR INSERT
    TO authenticated
    WITH CHECK (
        bucket_id = 'evidence'
        AND public.is_org_analyst(public.storage_org_uuid(name))
    );

DROP POLICY IF EXISTS evidence_bucket_delete ON storage.objects;
CREATE POLICY evidence_bucket_delete ON storage.objects
    FOR DELETE
    TO authenticated
    USING (
        bucket_id = 'evidence'
        AND public.is_org_admin(public.storage_org_uuid(name))
    );

DROP POLICY IF EXISTS reports_bucket_read ON storage.objects;
CREATE POLICY reports_bucket_read ON storage.objects
    FOR SELECT
    TO authenticated
    USING (
        bucket_id = 'reports'
        AND public.is_org_member(public.storage_org_uuid(name))
    );

DROP POLICY IF EXISTS reports_bucket_insert ON storage.objects;
CREATE POLICY reports_bucket_insert ON storage.objects
    FOR INSERT
    TO authenticated
    WITH CHECK (
        bucket_id = 'reports'
        AND public.is_org_analyst(public.storage_org_uuid(name))
    );

-- 10. Enable Supabase Realtime on Live SOC Tables
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_publication WHERE pubname = 'supabase_realtime') THEN
        BEGIN
            ALTER PUBLICATION supabase_realtime ADD TABLE public.alerts;
        EXCEPTION WHEN duplicate_object THEN NULL;
        END;
        BEGIN
            ALTER PUBLICATION supabase_realtime ADD TABLE public.incidents;
        EXCEPTION WHEN duplicate_object THEN NULL;
        END;
        BEGIN
            ALTER PUBLICATION supabase_realtime ADD TABLE public.security_events;
        EXCEPTION WHEN duplicate_object THEN NULL;
        END;
        BEGIN
            ALTER PUBLICATION supabase_realtime ADD TABLE public.notifications;
        EXCEPTION WHEN duplicate_object THEN NULL;
        END;
        BEGIN
            ALTER PUBLICATION supabase_realtime ADD TABLE public.scan_jobs;
        EXCEPTION WHEN duplicate_object THEN NULL;
        END;
    END IF;
END $$;
