-- ==============================================================================
-- CyberSentinel AI - 004 Digital Forensics, Reports & Audit Trail
-- ==============================================================================

-- 13. Evidence Files (Metadata for Private Storage Bucket)
CREATE TABLE IF NOT EXISTS public.evidence_files (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES public.organizations(id) ON DELETE CASCADE,
    incident_id UUID NOT NULL REFERENCES public.incidents(id) ON DELETE CASCADE,
    file_name TEXT NOT NULL,
    artifact_type TEXT NOT NULL
        CHECK (artifact_type IN ('pcap', 'memory_dump', 'disk_image', 'log_bundle', 'zap_report', 'other')),
    storage_bucket TEXT NOT NULL DEFAULT 'evidence'
        CHECK (storage_bucket IN ('evidence', 'reports')),
    storage_path TEXT NOT NULL,
    mime_type TEXT,
    file_size_bytes BIGINT NOT NULL DEFAULT 0 CHECK (file_size_bytes >= 0),
    uploaded_by UUID REFERENCES public.profiles(id) ON DELETE SET NULL,
    uploaded_at TIMESTAMPTZ NOT NULL DEFAULT TIMEZONE('utc', NOW()),
    CONSTRAINT uq_evidence_storage_location UNIQUE (storage_bucket, storage_path)
);

-- 14. Evidence Cryptographic Hashes
CREATE TABLE IF NOT EXISTS public.evidence_hashes (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES public.organizations(id) ON DELETE CASCADE,
    evidence_file_id UUID NOT NULL REFERENCES public.evidence_files(id) ON DELETE CASCADE,
    algorithm TEXT NOT NULL DEFAULT 'sha256'
        CHECK (algorithm IN ('sha256', 'sha512', 'blake2b')),
    digest TEXT NOT NULL CHECK (char_length(digest) >= 32),
    verified BOOLEAN NOT NULL DEFAULT TRUE,
    verified_at TIMESTAMPTZ NOT NULL DEFAULT TIMEZONE('utc', NOW()),
    created_at TIMESTAMPTZ NOT NULL DEFAULT TIMEZONE('utc', NOW()),
    CONSTRAINT uq_evidence_hash_algo UNIQUE (evidence_file_id, algorithm)
);

-- 15. Chain of Custody (Immutable Append-Only Ledger)
CREATE TABLE IF NOT EXISTS public.chain_of_custody (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES public.organizations(id) ON DELETE CASCADE,
    evidence_file_id UUID NOT NULL REFERENCES public.evidence_files(id) ON DELETE CASCADE,
    actor_id UUID REFERENCES public.profiles(id) ON DELETE SET NULL,
    action TEXT NOT NULL
        CHECK (action IN ('collected', 'uploaded', 'verified', 'transferred', 'accessed', 'archived')),
    notes TEXT,
    signature_hash TEXT,
    recorded_at TIMESTAMPTZ NOT NULL DEFAULT TIMEZONE('utc', NOW())
);

-- 16. Generated Report Records
CREATE TABLE IF NOT EXISTS public.report_records (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES public.organizations(id) ON DELETE CASCADE,
    title TEXT NOT NULL,
    report_type TEXT NOT NULL
        CHECK (report_type IN ('executive_posture', 'incident_summary', 'compliance_audit', 'vulnerability_digest')),
    storage_bucket TEXT NOT NULL DEFAULT 'reports'
        CHECK (storage_bucket = 'reports'),
    storage_path TEXT NOT NULL,
    generated_by UUID REFERENCES public.profiles(id) ON DELETE SET NULL,
    status TEXT NOT NULL DEFAULT 'ready'
        CHECK (status IN ('generating', 'ready', 'failed')),
    period_start TIMESTAMPTZ,
    period_end TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT TIMEZONE('utc', NOW()),
    CONSTRAINT uq_report_storage_path UNIQUE (storage_bucket, storage_path)
);

-- 17. Immutable Audit Logs
CREATE TABLE IF NOT EXISTS public.audit_logs (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES public.organizations(id) ON DELETE CASCADE,
    actor_id UUID REFERENCES public.profiles(id) ON DELETE SET NULL,
    action TEXT NOT NULL,
    resource_type TEXT NOT NULL,
    resource_id UUID,
    outcome TEXT NOT NULL DEFAULT 'allowed'
        CHECK (outcome IN ('allowed', 'denied', 'error')),
    ip_address INET,
    metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT TIMEZONE('utc', NOW())
);

-- Indexes & Immutability Triggers
CREATE INDEX IF NOT EXISTS idx_evidence_files_inc ON public.evidence_files(organization_id, incident_id);
CREATE INDEX IF NOT EXISTS idx_chain_of_custody_evd ON public.chain_of_custody(evidence_file_id, recorded_at ASC);
CREATE INDEX IF NOT EXISTS idx_audit_logs_org_created ON public.audit_logs(organization_id, created_at DESC);

CREATE OR REPLACE FUNCTION public.prevent_immutable_modification()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
    RAISE EXCEPTION 'Records in % are immutable and cannot be modified or deleted.', TG_TABLE_NAME;
END;
$$;

DROP TRIGGER IF EXISTS trg_audit_logs_immutable ON public.audit_logs;
CREATE TRIGGER trg_audit_logs_immutable
    BEFORE UPDATE OR DELETE ON public.audit_logs
    FOR EACH ROW EXECUTE FUNCTION public.prevent_immutable_modification();

DROP TRIGGER IF EXISTS trg_chain_of_custody_immutable ON public.chain_of_custody;
CREATE TRIGGER trg_chain_of_custody_immutable
    BEFORE UPDATE OR DELETE ON public.chain_of_custody
    FOR EACH ROW EXECUTE FUNCTION public.prevent_immutable_modification();
