# CyberSentinel AI — n8n Automation & SOAR Setup

Importable workflow templates for Phase 10 automated alerting, digests, forensic tamper warnings, and optional WhatsApp notifications.

## Workflow Architecture

`CyberSentinel backend → Authenticated webhook (HMAC-SHA256) → Payload validation → Condition → Notification → Delivery log callback`

## Included Workflow Templates (`automation/n8n/` & `automation/workflows/`)

Standard import paths under `automation/n8n/`:

1. `critical-alert.json` — Critical SIEM/correlation alert alerts via SMTP + delivery callback.
2. `incident-notification.json` — High/critical incident escalation to incident lead.
3. `daily-summary.json` — Daily SOC summary email digest.
4. `weekly-report.json` — Weekly executive cybersecurity report notice.
5. `evidence-integrity-alert.json` — Forensic SHA-256 verification failure alert.
6. `whatsapp-notification.json` — Optional Meta WhatsApp Cloud API responder alert.

*(Numbered copies are also retained under `automation/workflows/01-*.json` .. `06-*.json` for the backend template API.)*

## Importing Into n8n

1. Start n8n locally (`npx n8n` or Docker Compose service on `http://localhost:5678`).
2. Copy `automation/.env.example` to your n8n environment (never commit real credentials).
3. In n8n UI, choose **Workflows → Import from File** and select any JSON in `automation/workflows/`.
4. Configure SMTP credentials inside the `emailSend` nodes (and optional WhatsApp Cloud API variables for template `06`).
5. Copy the webhook base URL (e.g., `http://localhost:5678/webhook`) and a strong random secret into `backend/.env`:
   - `N8N_WEBHOOK_BASE_URL`
   - `N8N_WEBHOOK_SECRET`
6. Activate the imported workflows in n8n and trigger a test event from **Dashboard → Automation**.

## Security Guardrails

- Outbound webhooks include `X-CyberSentinel-Signature: sha256=<hmac>`, `X-CyberSentinel-Event`, and `X-CyberSentinel-Idempotency-Key`.
- Inbound callbacks to `POST /api/v1/automation/webhook/callback` fail closed (`401`) if the HMAC-SHA256 signature is missing or invalid.
- Idempotency keys prevent duplicate notification delivery on retries.
- Rate limits protect external SMTP, WhatsApp, and n8n endpoints.
- All credentials remain server-side only (`backend/.env` and n8n secrets).
