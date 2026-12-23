-- ==============================================================================
-- CyberSentinel AI — Safe First Organization & Owner Onboarding Script
-- Run in Supabase Dashboard -> SQL Editor ONLY by the authorized project owner.
--
-- Safety guarantees:
--   * Idempotent (safe to re-run; uses ON CONFLICT DO NOTHING).
--   * Never disables Row Level Security (RLS) or authorization checks.
--   * Never resets, deletes, or modifies unrelated users or organizations.
--   * Grants 'administrator' ONLY to the single verified owner email below.
--
-- Supported roles in public.organization_members:
--   'administrator' | 'soc_analyst' | 'viewer'
-- ==============================================================================

-- 1. Preview registered Auth users first (confirm the owner email exists)
SELECT id, email, email_confirmed_at, created_at
FROM auth.users
ORDER BY created_at ASC;

-- 2. Establish the first organization and assign the single authorized owner
DO $$
DECLARE
    -- TODO: Replace with the exact verified owner email from auth.users above.
    v_owner_email CONSTANT TEXT := 'mokshgala.ijs009@gmail.com';
    v_org_name    CONSTANT TEXT := 'CyberSentinel Lab';
    v_org_slug    CONSTANT TEXT := 'cybersentinel-lab';

    v_user_id UUID;
    v_full_name TEXT;
    v_org_id UUID;
BEGIN
    SELECT u.id, COALESCE(NULLIF(trim(u.raw_user_meta_data ->> 'full_name'), ''), split_part(u.email, '@', 1))
    INTO v_user_id, v_full_name
    FROM auth.users u
    WHERE lower(u.email) = lower(v_owner_email)
    LIMIT 1;

    IF v_user_id IS NULL THEN
        RAISE EXCEPTION 'Owner user % not found in auth.users. Register and verify email first.', v_owner_email;
    END IF;

    INSERT INTO public.organizations (name, slug, plan_tier)
    VALUES (v_org_name, v_org_slug, 'enterprise')
    ON CONFLICT (slug) DO NOTHING;

    SELECT id INTO v_org_id
    FROM public.organizations
    WHERE slug = v_org_slug
    LIMIT 1;

    INSERT INTO public.profiles (id, email, full_name, default_organization_id)
    VALUES (v_user_id, lower(v_owner_email), v_full_name, v_org_id)
    ON CONFLICT (id) DO UPDATE
        SET default_organization_id = COALESCE(public.profiles.default_organization_id, EXCLUDED.default_organization_id);

    INSERT INTO public.organization_members (organization_id, user_id, role)
    VALUES (v_org_id, v_user_id, 'administrator')
    ON CONFLICT (organization_id, user_id) DO NOTHING;

    RAISE NOTICE 'Verified owner onboarding complete: user=% org=% (%)', v_owner_email, v_org_name, v_org_id;
END $$;

-- 3. Verify the relationship chain: auth.users -> profiles -> organization_members -> organizations
SELECT
    u.email,
    u.email_confirmed_at,
    p.default_organization_id,
    o.name AS organization_name,
    o.slug AS organization_slug,
    om.role,
    om.joined_at
FROM auth.users u
LEFT JOIN public.profiles p ON p.id = u.id
LEFT JOIN public.organization_members om ON om.user_id = u.id
LEFT JOIN public.organizations o ON o.id = om.organization_id
ORDER BY u.created_at ASC;
