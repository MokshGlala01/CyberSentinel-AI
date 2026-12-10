-- ==============================================================================
-- CyberSentinel AI - Phase 3 Private Storage Buckets & Supabase Realtime
-- ==============================================================================

-- 1. Create Private Storage Buckets (signed URL access only)
INSERT INTO storage.buckets (id, name, public, file_size_limit)
VALUES
    ('evidence', 'evidence', FALSE, 104857600),
    ('reports', 'reports', FALSE, 26214400)
ON CONFLICT (id) DO UPDATE
    SET public = FALSE,
        file_size_limit = EXCLUDED.file_size_limit;

-- 2. Storage Object RLS Policies (path convention: <organization_id>/<filename>)
DROP POLICY IF EXISTS evidence_bucket_read ON storage.objects;
CREATE POLICY evidence_bucket_read ON storage.objects
    FOR SELECT
    TO authenticated
    USING (
        bucket_id = 'evidence'
        AND public.is_org_member((storage.foldername(name))[1]::uuid)
    );

DROP POLICY IF EXISTS evidence_bucket_insert ON storage.objects;
CREATE POLICY evidence_bucket_insert ON storage.objects
    FOR INSERT
    TO authenticated
    WITH CHECK (
        bucket_id = 'evidence'
        AND public.is_org_analyst((storage.foldername(name))[1]::uuid)
    );

DROP POLICY IF EXISTS evidence_bucket_delete ON storage.objects;
CREATE POLICY evidence_bucket_delete ON storage.objects
    FOR DELETE
    TO authenticated
    USING (
        bucket_id = 'evidence'
        AND public.is_org_admin((storage.foldername(name))[1]::uuid)
    );

DROP POLICY IF EXISTS reports_bucket_read ON storage.objects;
CREATE POLICY reports_bucket_read ON storage.objects
    FOR SELECT
    TO authenticated
    USING (
        bucket_id = 'reports'
        AND public.is_org_member((storage.foldername(name))[1]::uuid)
    );

DROP POLICY IF EXISTS reports_bucket_insert ON storage.objects;
CREATE POLICY reports_bucket_insert ON storage.objects
    FOR INSERT
    TO authenticated
    WITH CHECK (
        bucket_id = 'reports'
        AND public.is_org_analyst((storage.foldername(name))[1]::uuid)
    );

-- 3. Enable Supabase Realtime on Live SOC Tables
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
