# CyberSentinel AI — Supabase Setup & Security Guide

This guide covers provisioning PostgreSQL, Authentication, Row Level Security (RLS), Private Storage Buckets, and Realtime for **Phase 3**.

---

## 1. Environment Variables

Configure these keys in your local **gitignored** files (`frontend/.env.local` and `backend/.env`), never in committed files:

| Variable | Location | Purpose |
| :--- | :--- | :--- |
| `NEXT_PUBLIC_SUPABASE_URL` | Frontend | Supabase project API URL (`https://<ref>.supabase.co`) |
| `NEXT_PUBLIC_SUPABASE_PUBLISHABLE_KEY` | Frontend | Publishable/anon client key (safe in browser because RLS is enforced) |
| `NEXT_PUBLIC_API_URL` | Frontend | FastAPI base URL (`http://localhost:8000/api/v1`) |
| `SUPABASE_URL` | Backend | Supabase project API URL |
| `SUPABASE_SECRET_KEY` | Backend | Server-side secret key (**NEVER** expose to frontend) |
| `SUPABASE_JWT_SECRET` | Backend | Optional HS256 JWT secret fallback (asymmetric JWKS is also supported) |
| `DATABASE_URL` | Backend | PostgreSQL connection URI (`postgresql://...` or `postgresql+psycopg://...`) |

> **Demo Mode Fallback:** If Supabase credentials are unavailable or omitted, the frontend automatically runs in **Demo Mode** with synthetic telemetry banners while preserving full UI navigation.

---

## 2. Applying SQL Migrations & Seed Data

### Option A — Supabase Dashboard SQL Editor (Manual Setup)
1. Open your Supabase Dashboard -> **SQL Editor**.
2. Execute the migrations in exact order:
   1. [001_initial_schema.sql](file:///c:/Users/Dell/Desktop/CyberSentinel-AI/supabase/migrations/001_initial_schema.sql)
   2. [002_security_events.sql](file:///c:/Users/Dell/Desktop/CyberSentinel-AI/supabase/migrations/002_security_events.sql)
   3. [003_incident_management.sql](file:///c:/Users/Dell/Desktop/CyberSentinel-AI/supabase/migrations/003_incident_management.sql)
   4. [004_digital_forensics.sql](file:///c:/Users/Dell/Desktop/CyberSentinel-AI/supabase/migrations/004_digital_forensics.sql)
   5. [005_ml_and_intelligence.sql](file:///c:/Users/Dell/Desktop/CyberSentinel-AI/supabase/migrations/005_ml_and_intelligence.sql)
   6. [006_security_policies.sql](file:///c:/Users/Dell/Desktop/CyberSentinel-AI/supabase/migrations/006_security_policies.sql)
3. Optionally execute [seed.sql](file:///c:/Users/Dell/Desktop/CyberSentinel-AI/supabase/seed.sql) to populate two isolated sample organizations (`Sentinel Defense Labs` and `Aegis Cloud Corp`).

### Option B — Supabase CLI
```bash
supabase link --project-ref <your-project-ref>
supabase db push
```

---

## 3. Authentication & Redirect URLs

In **Supabase Dashboard -> Authentication -> URL Configuration**:
- **Site URL:** `http://localhost:3000`
- **Additional Redirect URLs:**
  - `http://localhost:3000/auth/callback`
  - `http://localhost:3000/reset-password`
  - `http://localhost:3001/auth/callback` (if running alternate local port)
  - `http://localhost:3001/reset-password`
- Enable **Confirm email** under **Authentication -> Providers -> Email** so `/register` triggers verification emails and redirects to `/auth/callback`.

---

## 4. Assigning Initial Administrator Membership

After registering your first user via `/register`, promote them inside Supabase SQL Editor (server-side only, preventing client-side privilege escalation):

```sql
INSERT INTO public.organization_members (organization_id, user_id, role)
SELECT
    '11111111-1111-4111-8111-111111111111',
    id,
    'administrator'
FROM public.profiles
WHERE email = 'your-admin@domain.com'
ON CONFLICT (organization_id, user_id) DO UPDATE SET role = 'administrator';

UPDATE public.profiles
SET default_organization_id = '11111111-1111-4111-8111-111111111111'
WHERE email = 'your-admin@domain.com';
```

---

## 5. Private Storage Buckets & Short-Lived Signed URLs

- `0003_storage_and_realtime.sql` provisions two private buckets: `evidence` (100 MB limit) and `reports` (25 MB limit).
- All objects must use the `<organization_id>/<subpath>` prefix.
- The backend `POST /api/v1/storage/signed-url` endpoint enforces organization membership, role permissions, and path sanitization, returning short-lived signed URLs (`SIGNED_URL_TTL_SECONDS=300` by default) via `SUPABASE_SECRET_KEY`.

---

## 6. Realtime Subscriptions

`0003_storage_and_realtime.sql` adds `alerts`, `incidents`, `security_events`, `notifications`, and `scan_jobs` to `supabase_realtime`. The frontend subscribes only for authenticated users scoped by `organization_id=eq.<org_id>`.
