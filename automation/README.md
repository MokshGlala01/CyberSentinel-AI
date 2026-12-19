# CyberSentinel AI — n8n Automation & SOAR Setup

Importable workflow templates for Phase 10 automated alerting, digests, forensic tamper warnings, and optional WhatsApp notifications.

## Workflow Architecture

`CyberSentinel backend → Authenticated webhook (HMAC-SHA256) → Payload validation → Condition → Notification → Delivery log callback`

## Included Workflow Templates (`automation/workflows/`)

1. `01-critical-security-alert-notification.json` — Critical SIEM/correlation alert alerts via SMTP + delivery callback.
2. `02-high-risk-incident-notification.json` — High/critical incident escalation to incident lead.
3. `03-daily-security-summary.json` — Daily SOC summary email digest.
4. `04-weekly-cybersecurity-report.json` — Weekly executive cybersecurity report notice.
5. `05-evidence-integrity-mismatch-notification.json` — Forensic SHA-256 verification failure alert.
6. `06-optional-whatsapp-notification.json` — Optional Meta WhatsApp Cloud API responder alert.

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
