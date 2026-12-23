-- ==============================================================================
-- CyberSentinel AI - 015 Organization Invitations & Secure Onboarding
-- Enables administrator-controlled, expiring, single-use invitation tokens.
-- Plaintext invitation tokens are NEVER stored; only SHA-256 hashes are saved.
-- ==============================================================================

CREATE TABLE IF NOT EXISTS public.organization_invitations (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES public.organizations(id) ON DELETE CASCADE,
    email TEXT NOT NULL CHECK (char_length(trim(email)) >= 3),
    role TEXT NOT NULL DEFAULT 'viewer'
        CHECK (role IN ('administrator', 'soc_analyst', 'viewer')),
    token_hash TEXT NOT NULL UNIQUE,
    invited_by UUID REFERENCES public.profiles(id) ON DELETE SET NULL,
    status TEXT NOT NULL DEFAULT 'pending'
        CHECK (status IN ('pending', 'accepted', 'revoked', 'expired')),
    expires_at TIMESTAMPTZ NOT NULL,
    accepted_by UUID REFERENCES public.profiles(id) ON DELETE SET NULL,
    accepted_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT TIMEZONE('utc', NOW())
);

CREATE INDEX IF NOT EXISTS idx_org_invitations_org_status
    ON public.organization_invitations(organization_id, status, expires_at);

CREATE INDEX IF NOT EXISTS idx_org_invitations_email_status
    ON public.organization_invitations(lower(email), status);

CREATE UNIQUE INDEX IF NOT EXISTS uq_org_invitations_pending_email
    ON public.organization_invitations(organization_id, lower(email))
    WHERE status = 'pending';

-- Row Level Security: strictly Administrator-only within the owning organization
ALTER TABLE public.organization_invitations ENABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS org_invitations_admin_all ON public.organization_invitations;
CREATE POLICY org_invitations_admin_all ON public.organization_invitations
    FOR ALL
    USING (public.is_org_admin(organization_id))
    WITH CHECK (public.is_org_admin(organization_id));
