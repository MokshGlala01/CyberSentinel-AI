# CyberSentinel AI — Production Deployment Guide

> **Deployment Status Notice:** No cloud deployment (Vercel, Render, Fly.io, AWS, GCP, etc.) has been executed or verified from this workspace. This document provides production-ready configurations, environment separation rules, and exact manual steps to deploy safely.

---

## 1. Environment Separation Policy

CyberSentinel AI separates public demonstration access from private security operations:

| Environment | Allowed Data & Services | Network Exposure |
| :--- | :--- | :--- |
| **Public Demo (Vercel + optional Demo API)** | Synthetic datasets only (RFC 5737 IPs `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`). Demo Mode UI enabled. Zero lab credentials, zero live evidence files. | Public HTTPS only. |
| **Private Lab / Authorized SOC** | Live **Wazuh Indexer (`:9200`) / Server API (`:55000`)**, **Snort IDS**, **n8n SOAR (`:5678`)**, private evidence vault, and allowlisted Nmap/ZAP lab targets. | Internal host-only/VPN/VirtualBox network only. **Never expose publicly.** |

---

## 2. Frontend Deployment on Vercel

Configuration file: [frontend/vercel.json](../frontend/vercel.json)

### Steps
1. Import the GitHub repository into Vercel.
2. Set **Root Directory** to `frontend`.
3. Confirm Vercel detects **Next.js** (`installCommand: npm ci`, `buildCommand: npm run build`).
4. Configure these **Environment Variables** in Vercel Project Settings (never add `SUPABASE_SECRET_KEY`, `DATABASE_URL`, `GEMINI_API_KEY`, or sensor passwords to Vercel):
   - `NEXT_PUBLIC_APP_NAME=CyberSentinel AI`
   - `NEXT_PUBLIC_API_URL=https://<your-backend-https-domain>/api/v1` *(leave pointed at an isolated synthetic-only demo backend for public demos)*
   - `NEXT_PUBLIC_SUPABASE_URL=https://<your-project-ref>.supabase.co`
   - `NEXT_PUBLIC_SUPABASE_PUBLISHABLE_KEY=<your-publishable-or-anon-key>`
5. Configure **Supabase Authentication Redirect URLs** (`Authentication -> URL Configuration` in Supabase Dashboard):
   - **Site URL:** `https://<your-vercel-app>.vercel.app`
   - **Additional Redirect URLs:**
     - `https://<your-vercel-app>.vercel.app/auth/callback`
     - `https://<your-vercel-app>.vercel.app/reset-password`
     - `http://localhost:3000/auth/callback` *(local dev)*
     - `http://localhost:3000/reset-password` *(local dev)*
6. Verify error handling and headers:
   - [next.config.ts](../frontend/next.config.ts) disables `X-Powered-By` and attaches `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy`, `Permissions-Policy`, and `Cross-Origin-Opener-Policy`.
   - Route error/loading boundaries live in `src/app/error.tsx`, `src/app/dashboard/error.tsx`, and `src/app/dashboard/loading.tsx`.
   - Ensure the backend `CORS_ORIGINS` includes the exact `https://<your-vercel-app>.vercel.app` origin (comma-separated, no trailing slash).

---

## 3. Backend Deployment with Docker

Files: [backend/Dockerfile](../backend/Dockerfile), [backend/.dockerignore](../backend/.dockerignore), [frontend/Dockerfile](../frontend/Dockerfile), [docker-compose.yml](../docker-compose.yml).

### Dependency Lockfile Note
- [backend/requirements.txt](../backend/requirements.txt) defines portable semver ranges for Linux Python `3.12-slim` Docker builds.
- [backend/requirements.lock](../backend/requirements.lock) records the exact local development freeze (generated on Windows Python `3.14.10`); do not install it blindly on a different OS/Python minor version without regenerating inside a Linux Python `3.12` container (`pip freeze > requirements.lock`).

### Production Startup Commands

Build and start the **core stack** (bound strictly to `127.0.0.1` by default — put a TLS reverse proxy such as Nginx, Caddy, or Traefik in front for public HTTPS):

```powershell
# Copy real env files first (never commit them)
Copy-Item backend/.env.example backend/.env
Copy-Item frontend/.env.example frontend/.env.local

# Build & start Backend + Frontend
docker compose up -d --build

# Check container health
docker compose ps
Invoke-RestMethod http://127.0.0.1:8000/api/v1/health
```

Optional **private-lab n8n automation profile** (strictly localhost-bound on `127.0.0.1:5678`):

```powershell
docker compose --profile private-lab up -d n8n
```

Direct backend container build & run:

```powershell
docker build -t cybersentinel-backend:v1.0.0 ./backend
docker run -d --name cybersentinel-backend `
  --env-file ./backend/.env `
  -e ENVIRONMENT=production `
  -e DEBUG=false `
  -e UVICORN_WORKERS=1 `
  -p 127.0.0.1:8000:8000 `
  -v "${PWD}/ml/models:/ml/models:ro" `
  -v "${PWD}/ml/evaluation:/ml/evaluation:ro" `
  cybersentinel-backend:v1.0.0
```

### Production Security Checklist
- Set `ENVIRONMENT=production` and `DEBUG=false` (enables HSTS header in `SecurityHeadersMiddleware`).
- Set `CORS_ORIGINS` strictly to your HTTPS frontend domain(s).
- Leave `TRUST_PROXY_HEADERS=false` unless running behind a verified reverse proxy that strips untrusted `X-Forwarded-For` headers.
- Keep `UVICORN_WORKERS=1` while using in-process rate limiting (switch to Redis-backed rate limiting before scaling workers/replicas).
- Use `Supabase Cloud PostgreSQL` `DATABASE_URL` in production so `auth.users` matches Supabase Auth natively (avoiding the local stub sync limitation).
- Rotate any API keys (`GEMINI_API_KEY`, `VIRUSTOTAL_API_KEY`, `ABUSEIPDB_API_KEY`, `NVD_API_KEY`, `N8N_WEBHOOK_SECRET`) before production deployment.
- Mount structured JSON logs (`docker-compose.yml` configures `json-file` driver with `10m` × `3` rotation); backend logs format as `ISO8601 | LEVEL | logger | message` to `stdout`.

---

## 4. Required Manual Setup & Credential Matrix

| Integration | Env Vars Required | Status Without Credentials |
| :--- | :--- | :--- |
| Supabase PostgreSQL & Auth | `DATABASE_URL`, `SUPABASE_URL`, `SUPABASE_SECRET_KEY`, `SUPABASE_JWT_SECRET`, `NEXT_PUBLIC_SUPABASE_URL`, `NEXT_PUBLIC_SUPABASE_PUBLISHABLE_KEY` | Demo Mode UI operates offline; `/api/v1/health` reports DB status. |
| Wazuh SIEM & Indexer | `WAZUH_INDEXER_URL`, `WAZUH_INDEXER_USERNAME`, `WAZUH_INDEXER_PASSWORD`, `WAZUH_CA_CERT`, `WAZUH_API_URL`, `WAZUH_API_USERNAME`, `WAZUH_API_PASSWORD` | Safe offline sample import fallback (`security-lab/sample-logs/`). |
| Threat Intelligence | `VIRUSTOTAL_API_KEY`, `ABUSEIPDB_API_KEY`, `NVD_API_KEY` | Explicit unavailable status; zero fabricated scores. |
| Gemini AI Assistant | `GEMINI_API_KEY`, `GEMINI_MODEL` | Labeled rule-based defensive fallback. |
| n8n SOAR Automation | `N8N_WEBHOOK_BASE_URL`, `N8N_WEBHOOK_SECRET` *(plus switch n8n Webhook node auth to `None` or configure matching Basic Auth)* | Workflow templates downloadable; dispatches logged as failed/unconfigured. |
| SMTP / WhatsApp Alerts | `SMTP_*` / `WHATSAPP_*` | Optional; in-app notifications continue working. |
