-- ==============================================================================
-- CyberSentinel AI - 009 Digital Forensics & Secure Evidence Management
-- Adds forensic investigation cases, extends evidence_files and chain_of_custody
-- with SHA-256 hash chaining, adds append-only evidence access logs, and RLS.
-- ==============================================================================

-- 1. Forensic Investigation Cases (linked to Security Incidents)
CREATE TABLE IF NOT EXISTS public.forensic_cases (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES public.organizations(id) ON DELETE CASCADE,
    incident_id UUID NOT NULL REFERENCES public.incidents(id) ON DELETE CASCADE,
    case_number TEXT NOT NULL,
    title TEXT NOT NULL,
    summary TEXT,
    priority TEXT NOT NULL DEFAULT 'high'
        CHECK (priority IN ('low', 'medium', 'high', 'critical')),
    status TEXT NOT NULL DEFAULT 'open'
        CHECK (status IN ('open', 'in_analysis', 'verified', 'reported', 'closed')),
    lead_examiner_id UUID REFERENCES public.profiles(id) ON DELETE SET NULL,
    created_by UUID REFERENCES public.profiles(id) ON DELETE SET NULL,
    findings TEXT,
    limitations TEXT,
    recommendations TEXT,
    reconstructed_timeline JSONB NOT NULL DEFAULT '[]'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT TIMEZONE('utc', NOW()),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT TIMEZONE('utc', NOW()),
    CONSTRAINT uq_forensic_cases_org_number UNIQUE (organization_id, case_number)
);

CREATE INDEX IF NOT EXISTS idx_forensic_cases_org_incident
    ON public.forensic_cases(organization_id, incident_id, updated_at DESC);

DROP TRIGGER IF EXISTS trg_forensic_cases_updated_at ON public.forensic_cases;
CREATE TRIGGER trg_forensic_cases_updated_at BEFORE UPDATE ON public.forensic_cases
    FOR EACH ROW EXECUTE FUNCTION public.set_updated_at();

-- 2. Extend Evidence Files for Case Linkage, Metadata, Categorization & Integrity State
ALTER TABLE public.evidence_files
    ADD COLUMN IF NOT EXISTS forensic_case_id UUID REFERENCES public.forensic_cases(id) ON DELETE SET NULL,
    ADD COLUMN IF NOT EXISTS original_filename TEXT,
    ADD COLUMN IF NOT EXISTS category TEXT NOT NULL DEFAULT 'host_artifact',
    ADD COLUMN IF NOT EXISTS sha256_hash TEXT,
    ADD COLUMN IF NOT EXISTS integrity_status TEXT NOT NULL DEFAULT 'verified',
    ADD COLUMN IF NOT EXISTS metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
    ADD COLUMN IF NOT EXISTS last_verified_at TIMESTAMPTZ;

ALTER TABLE public.evidence_files
    DROP CONSTRAINT IF EXISTS evidence_files_artifact_type_check;
ALTER TABLE public.evidence_files
    ADD CONSTRAINT evidence_files_artifact_type_check CHECK (
        artifact_type IN (
            'pcap',
            'memory_dump',
            'disk_image',
            'log_bundle',
            'zap_report',
            'document',
            'telemetry',
            'image',
            'other'
        )
    );

ALTER TABLE public.evidence_files
    DROP CONSTRAINT IF EXISTS evidence_files_integrity_status_check;
ALTER TABLE public.evidence_files
    ADD CONSTRAINT evidence_files_integrity_status_check CHECK (
        integrity_status IN ('verified', 'mismatch', 'pending', 'unavailable')
    );

CREATE INDEX IF NOT EXISTS idx_evidence_files_org_case
    ON public.evidence_files(organization_id, forensic_case_id, uploaded_at DESC);

-- 3. Extend Chain of Custody with Explicit Previous/Current Deterministic Hash Links
ALTER TABLE public.chain_of_custody
    ADD COLUMN IF NOT EXISTS previous_hash TEXT,
    ADD COLUMN IF NOT EXISTS current_hash TEXT,
    ADD COLUMN IF NOT EXISTS metadata JSONB NOT NULL DEFAULT '{}'::jsonb;

-- 4. Append-Only Evidence Access History Table
CREATE TABLE IF NOT EXISTS public.evidence_access_logs (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES public.organizations(id) ON DELETE CASCADE,
    evidence_file_id UUID NOT NULL REFERENCES public.evidence_files(id) ON DELETE CASCADE,
    actor_id UUID REFERENCES public.profiles(id) ON DELETE SET NULL,
    access_type TEXT NOT NULL
        CHECK (
            access_type IN (
                'uploaded',
                'viewed_metadata',
                'signed_download_url',
                'downloaded',
                'integrity_verified',
                'integrity_mismatch',
                'custody_recorded',
                'report_included'
            )
        ),
    ip_address TEXT,
    details JSONB NOT NULL DEFAULT '{}'::jsonb,
    accessed_at TIMESTAMPTZ NOT NULL DEFAULT TIMEZONE('utc', NOW())
);

CREATE INDEX IF NOT EXISTS idx_evidence_access_logs_evd
    ON public.evidence_access_logs(organization_id, evidence_file_id, accessed_at DESC);

DROP TRIGGER IF EXISTS trg_evidence_access_logs_immutable ON public.evidence_access_logs;
CREATE TRIGGER trg_evidence_access_logs_immutable
    BEFORE UPDATE OR DELETE ON public.evidence_access_logs
    FOR EACH ROW EXECUTE FUNCTION public.prevent_immutable_modification();

-- 5. Associate Investigation Notes & Report Records with Forensic Cases
ALTER TABLE public.investigation_notes
    ADD COLUMN IF NOT EXISTS forensic_case_id UUID REFERENCES public.forensic_cases(id) ON DELETE SET NULL;

CREATE INDEX IF NOT EXISTS idx_investigation_notes_case
    ON public.investigation_notes(organization_id, forensic_case_id, created_at DESC);

ALTER TABLE public.report_records
    ADD COLUMN IF NOT EXISTS forensic_case_id UUID REFERENCES public.forensic_cases(id) ON DELETE SET NULL,
    ADD COLUMN IF NOT EXISTS incident_id UUID REFERENCES public.incidents(id) ON DELETE SET NULL;

ALTER TABLE public.report_records
    DROP CONSTRAINT IF EXISTS report_records_report_type_check;
ALTER TABLE public.report_records
    ADD CONSTRAINT report_records_report_type_check CHECK (
        report_type IN (
            'executive_posture',
            'incident_summary',
            'compliance_audit',
            'vulnerability_digest',
            'forensic_investigation'
        )
    );

-- 6. Row Level Security for New Forensics Tables
ALTER TABLE public.forensic_cases ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.evidence_access_logs ENABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS forensic_cases_select ON public.forensic_cases;
CREATE POLICY forensic_cases_select ON public.forensic_cases
    FOR SELECT USING (public.is_org_member(organization_id));

DROP POLICY IF EXISTS forensic_cases_analyst_write ON public.forensic_cases;
CREATE POLICY forensic_cases_analyst_write ON public.forensic_cases FOR ALL
    USING (public.is_org_analyst(organization_id))
    WITH CHECK (public.is_org_analyst(organization_id));

DROP POLICY IF EXISTS evidence_access_logs_select ON public.evidence_access_logs;
CREATE POLICY evidence_access_logs_select ON public.evidence_access_logs
    FOR SELECT USING (public.is_org_member(organization_id));

DROP POLICY IF EXISTS evidence_access_logs_member_insert ON public.evidence_access_logs;
CREATE POLICY evidence_access_logs_member_insert ON public.evidence_access_logs
    FOR INSERT WITH CHECK (
        public.is_org_member(organization_id)
        AND (actor_id IS NULL OR actor_id = auth.uid())
    );
