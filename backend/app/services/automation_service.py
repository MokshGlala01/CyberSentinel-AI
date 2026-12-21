"""Phase 10 n8n SOAR automation, HMAC webhook verification & notification dispatch."""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import smtplib
import time
from collections import defaultdict, deque
from datetime import datetime, timezone
from email.message import EmailMessage
from pathlib import Path
from typing import Any, Deque, Dict, List, Tuple
from urllib.parse import urlparse
from uuid import UUID, uuid4

import httpx
from fastapi import HTTPException, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.models.soc import AutomationExecution, AutomationWorkflow, Notification
from app.schemas.phase10 import (
    AutomationChannelStatusOut,
    AutomationExecutionOut,
    AutomationTriggerRequest,
    AutomationWebhookCallbackRequest,
    WorkflowOut,
    WorkflowTemplateOut,
)
from app.services.audit_service import record_audit_event

_AUTO_RATE_BUCKETS: Dict[str, Deque[float]] = defaultdict(deque)

DEFAULT_WORKFLOW_TEMPLATES: List[Dict[str, Any]] = [
    {
        "template_id": "wf-critical-alert",
        "filename": "01-critical-security-alert-notification.json",
        "name": "Critical Security Alert Notification",
        "trigger_event": "critical_alert",
        "channels": ["in_app", "smtp", "n8n_webhook"],
        "description": (
            "Triggers on critical SIEM/correlation alerts with HMAC verification."
        ),
    },
    {
        "template_id": "wf-high-risk-incident",
        "filename": "02-high-risk-incident-notification.json",
        "name": "High-Risk Incident Notification",
        "trigger_event": "high_risk_incident",
        "channels": ["in_app", "smtp", "n8n_webhook"],
        "description": "Escalates high or critical incident creations to SOC responders.",
    },
    {
        "template_id": "wf-daily-summary",
        "filename": "03-daily-security-summary.json",
        "name": "Daily Security Summary",
        "trigger_event": "daily_summary",
        "channels": ["smtp", "in_app", "n8n_webhook"],
        "description": (
            "Scheduled daily digest delivering event, alert, and incident posture."
        ),
    },
    {
        "template_id": "wf-weekly-report",
        "filename": "04-weekly-cybersecurity-report.json",
        "name": "Weekly Cybersecurity Report",
        "trigger_event": "weekly_report",
        "channels": ["smtp", "n8n_webhook"],
        "description": (
            "Weekly executive cybersecurity report notice with private signed link."
        ),
    },
    {
        "template_id": "wf-evidence-mismatch",
        "filename": "05-evidence-integrity-mismatch-notification.json",
        "name": "Evidence Integrity Mismatch Notification",
        "trigger_event": "evidence_mismatch",
        "channels": ["in_app", "smtp", "n8n_webhook"],
        "description": "High-priority forensic integrity alert when a SHA-256 verification fails.",
    },
    {
        "template_id": "wf-whatsapp-optional",
        "filename": "06-optional-whatsapp-notification.json",
        "name": "Optional WhatsApp Notification",
        "trigger_event": "whatsapp_alert",
        "channels": ["whatsapp", "n8n_webhook"],
        "description": "Optional Meta WhatsApp Cloud API notification for authorized responders.",
    },
]

_EVENT_WEBHOOK_PATHS = {
    "critical_alert": "cybersentinel/critical-alert",
    "high_risk_incident": "cybersentinel/high-risk-incident",
    "daily_summary": "cybersentinel/daily-summary",
    "weekly_report": "cybersentinel/weekly-report",
    "evidence_mismatch": "cybersentinel/evidence-mismatch",
    "whatsapp_alert": "cybersentinel/whatsapp-alert",
}


def compute_webhook_signature(secret: str, raw_body: bytes) -> str:
    """Generate SHA-256 HMAC signature header formatted as 'sha256=<hex>'."""
    digest = hmac.new(secret.encode("utf-8"), raw_body, hashlib.sha256).hexdigest()
    return f"sha256={digest}"


def verify_webhook_signature(secret: str | None, raw_body: bytes, header_sig: str | None) -> bool:
    """Constant-time verification of X-CyberSentinel-Signature header."""
    if not secret or not secret.strip() or not header_sig:
        return False
    expected = compute_webhook_signature(secret.strip(), raw_body)
    return hmac.compare_digest(expected, header_sig.strip())


def _check_automation_rate_limit(org_id: UUID, limit: int, window_seconds: int = 60) -> bool:
    key = str(org_id)
    now = time.monotonic()
    bucket = _AUTO_RATE_BUCKETS[key]
    while bucket and now - bucket[0] > window_seconds:
        bucket.popleft()
    if len(bucket) >= limit:
        return False
    bucket.append(now)
    return True


def _resolve_workflows_dir() -> Path:
    candidates = [
        Path("automation/workflows"),
        Path("../automation/workflows"),
        Path(__file__).resolve().parents[3] / "automation" / "workflows",
    ]
    for path in candidates:
        if path.exists():
            return path
    return candidates[-1]


def list_workflow_templates() -> List[WorkflowTemplateOut]:
    wf_dir = _resolve_workflows_dir()
    results: List[WorkflowTemplateOut] = []
    for meta in DEFAULT_WORKFLOW_TEMPLATES:
        fpath = wf_dir / meta["filename"]
        wf_json: Dict[str, Any] = {}
        if fpath.exists():
            try:
                wf_json = json.loads(fpath.read_text(encoding="utf-8"))
            except json.JSONDecodeError:
                wf_json = {"error": "Template JSON could not be parsed."}
        results.append(
            WorkflowTemplateOut(
                template_id=meta["template_id"],
                filename=meta["filename"],
                name=meta["name"],
                trigger_event=meta["trigger_event"],
                channels=meta["channels"],
                description=meta["description"],
                workflow_json=wf_json,
            )
        )
    return results


def get_channel_status(settings: Settings) -> AutomationChannelStatusOut:
    n8n_url = (settings.N8N_WEBHOOK_BASE_URL or "").strip()
    secret = (settings.N8N_WEBHOOK_SECRET or "").strip()
    smtp_host = (settings.SMTP_HOST or "").strip()
    wa_token = (settings.WHATSAPP_ACCESS_TOKEN or "").strip()
    wa_phone = (settings.WHATSAPP_PHONE_NUMBER_ID or "").strip()
    return AutomationChannelStatusOut(
        n8n_webhook_configured=bool(n8n_url),
        webhook_secret_configured=bool(secret and secret != "replace-with-strong-hmac-secret"),
        smtp_configured=bool(smtp_host),
        whatsapp_configured=bool(wa_token and wa_phone),
    )


def _to_workflow_out(row: AutomationWorkflow) -> WorkflowOut:
    return WorkflowOut(
        id=row.id,
        organization_id=row.organization_id,
        name=row.name,
        n8n_workflow_id=row.n8n_workflow_id,
        trigger_event=row.trigger_event,
        is_enabled=row.is_enabled,
        config=row.config or {},
        last_run_at=row.last_run_at,
        created_at=row.created_at,
        updated_at=row.updated_at,
    )


def _to_execution_out(row: AutomationExecution) -> AutomationExecutionOut:
    return AutomationExecutionOut(
        id=row.id,
        organization_id=row.organization_id,
        workflow_id=row.workflow_id,
        workflow_name=row.workflow_name,
        event_type=row.event_type,
        idempotency_key=row.idempotency_key,
        channel=row.channel,
        status=row.status,
        signature_verified=row.signature_verified,
        retry_count=row.retry_count,
        http_status=row.http_status,
        payload_summary=row.payload_summary or {},
        error_message=row.error_message,
        is_synthetic=row.is_synthetic,
        delivered_at=row.delivered_at,
        created_at=row.created_at,
    )


def ensure_default_workflows(
    db: Session, *, organization_id: UUID, actor_id: UUID | None = None
) -> List[WorkflowOut]:
    existing = {
        row.name: row
        for row in db.scalars(
            select(AutomationWorkflow).where(AutomationWorkflow.organization_id == organization_id)
        ).all()
    }
    created = False
    for meta in DEFAULT_WORKFLOW_TEMPLATES:
        if meta["name"] in existing:
            continue
        wf = AutomationWorkflow(
            organization_id=organization_id,
            name=meta["name"],
            n8n_workflow_id=meta["template_id"],
            trigger_event=meta["trigger_event"],
            is_enabled=meta["trigger_event"] != "whatsapp_alert",
            config={
                "template_file": meta["filename"],
                "channels": meta["channels"],
                "description": meta["description"],
            },
            created_by=actor_id,
        )
        db.add(wf)
        created = True
    if created:
        db.commit()

    rows = db.scalars(
        select(AutomationWorkflow)
        .where(AutomationWorkflow.organization_id == organization_id)
        .order_by(AutomationWorkflow.created_at.asc())
    ).all()
    return [_to_workflow_out(r) for r in rows]


def _dispatch_n8n_webhook(
    settings: Settings,
    *,
    event_type: str,
    payload_bytes: bytes,
    idempotency_key: str,
    max_retries: int = 2,
) -> Tuple[str, int | None, int, bool, str | None]:
    base_url = (settings.N8N_WEBHOOK_BASE_URL or "").strip().rstrip("/")
    secret = (settings.N8N_WEBHOOK_SECRET or "").strip()
    if not base_url:
        return "skipped", None, 0, False, "N8N_WEBHOOK_BASE_URL is not configured."

    parsed_base = urlparse(base_url)
    if parsed_base.scheme not in {"http", "https"} or not parsed_base.hostname:
        return "failed", None, 0, False, "Invalid N8N_WEBHOOK_BASE_URL scheme or host."
    if parsed_base.username or parsed_base.password:
        return (
            "failed",
            None,
            0,
            False,
            "Embedded credentials in N8N_WEBHOOK_BASE_URL are forbidden.",
        )
    try:
        ip_obj = ipaddress.ip_address(parsed_base.hostname)
        if ip_obj.is_link_local or ip_obj.is_multicast:
            return "failed", None, 0, False, "Blocked link-local/metadata n8n webhook destination."
    except ValueError:
        pass

    path = _EVENT_WEBHOOK_PATHS.get(event_type, "cybersentinel/security-event")
    target_url = f"{base_url}/{path}"
    headers = {
        "Content-Type": "application/json",
        "X-CyberSentinel-Event": event_type,
        "X-CyberSentinel-Idempotency-Key": idempotency_key,
    }
    signed = False
    if secret:
        headers["X-CyberSentinel-Signature"] = compute_webhook_signature(secret, payload_bytes)
        signed = True

    attempts = 0
    last_status: int | None = None
    last_err: str | None = None

    for attempt in range(max_retries + 1):
        attempts = attempt
        try:
            with httpx.Client(
                timeout=5.0,
                verify=True,
                follow_redirects=False,
                trust_env=False,
            ) as client:
                resp = client.post(target_url, content=payload_bytes, headers=headers)
            last_status = resp.status_code
            if 200 <= resp.status_code < 300:
                return "delivered", resp.status_code, attempts, signed, None
            last_err = f"n8n webhook returned HTTP {resp.status_code}"
            if resp.status_code < 500:
                return "failed", resp.status_code, attempts, signed, last_err
        except httpx.TimeoutException:
            last_err = "n8n webhook timed out"
        except httpx.HTTPError as exc:
            last_err = f"n8n webhook connection error: {type(exc).__name__}"

    return "failed", last_status, attempts, signed, last_err


def _dispatch_smtp(
    settings: Settings,
    *,
    subject: str,
    body: str,
    recipient: str | None,
) -> Tuple[str, str | None]:
    host = (settings.SMTP_HOST or "").strip()
    if not host:
        return "skipped", "SMTP_HOST is not configured."
    to_addr = (recipient or settings.SMTP_USERNAME or "").strip()
    if not to_addr:
        return "skipped", "No SMTP recipient email provided."

    msg = EmailMessage()
    msg["Subject"] = f"[CyberSentinel AI] {subject}"
    msg["From"] = settings.SMTP_FROM_EMAIL or "alerts@cybersentinel.local"
    msg["To"] = to_addr
    msg.set_content(body)

    try:
        with smtplib.SMTP(host, settings.SMTP_PORT, timeout=8) as server:
            if settings.SMTP_USE_TLS:
                server.starttls()
            if settings.SMTP_USERNAME and settings.SMTP_PASSWORD:
                server.login(settings.SMTP_USERNAME, settings.SMTP_PASSWORD)
            server.send_message(msg)
        return "delivered", None
    except Exception as exc:
        return "failed", f"SMTP delivery error: {type(exc).__name__}"


def _dispatch_whatsapp(
    settings: Settings,
    *,
    message_text: str,
    recipient_phone: str | None,
) -> Tuple[str, int | None, str | None]:
    token = (settings.WHATSAPP_ACCESS_TOKEN or "").strip()
    phone_id = (settings.WHATSAPP_PHONE_NUMBER_ID or "").strip()
    base_url = (settings.WHATSAPP_API_URL or "https://graph.facebook.com/v20.0").rstrip("/")
    to_num = (recipient_phone or settings.WHATSAPP_DEFAULT_RECIPIENT or "").strip()
    if not (token and phone_id):
        return "skipped", None, "WhatsApp Cloud API credentials are not configured."
    if not to_num:
        return "skipped", None, "No WhatsApp recipient phone number provided."

    url = f"{base_url}/{phone_id}/messages"
    payload = {
        "messaging_product": "whatsapp",
        "to": to_num,
        "type": "text",
        "text": {"body": message_text[:1000]},
    }
    try:
        with httpx.Client(timeout=8.0, verify=True) as client:
            resp = client.post(
                url,
                headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
                json=payload,
            )
        if 200 <= resp.status_code < 300:
            return "delivered", resp.status_code, None
        return "failed", resp.status_code, f"WhatsApp API returned HTTP {resp.status_code}"
    except httpx.HTTPError as exc:
        return "failed", None, f"WhatsApp network error: {type(exc).__name__}"


class AutomationService:
    def trigger(
        self,
        db: Session,
        settings: Settings,
        *,
        organization_id: UUID,
        actor_id: UUID,
        payload: AutomationTriggerRequest,
        ip_address: str | None = None,
    ) -> List[AutomationExecutionOut]:
        ensure_default_workflows(db, organization_id=organization_id, actor_id=actor_id)
        wf = db.scalar(
            select(AutomationWorkflow).where(
                AutomationWorkflow.organization_id == organization_id,
                AutomationWorkflow.trigger_event == payload.event_type,
            )
        )
        wf_name = wf.name if wf else payload.event_type
        wf_id = wf.id if wf else None
        if wf is not None and not wf.is_enabled:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=f"Workflow '{wf.name}' is currently disabled.",
            )

        idem_key = (payload.idempotency_key or f"{payload.event_type}:{uuid4()}").strip()
        is_synth = payload.dataset_mode == "demo"
        now = datetime.now(timezone.utc)

        if not _check_automation_rate_limit(
            organization_id, settings.AUTOMATION_RATE_LIMIT_PER_MINUTE
        ):
            limited_row = AutomationExecution(
                organization_id=organization_id,
                workflow_id=wf_id,
                workflow_name=wf_name,
                event_type=payload.event_type,
                idempotency_key=f"{idem_key}:rl:{int(time.time() * 1000)}",
                channel="n8n_webhook",
                status="rate_limited",
                payload_summary={"title": payload.title, "severity": payload.severity},
                error_message="Organization automation dispatch rate limit exceeded.",
                is_synthetic=is_synth,
                executed_by=actor_id,
            )
            db.add(limited_row)
            db.commit()
            db.refresh(limited_row)
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Automation webhook rate limit exceeded. Wait before retrying.",
            )

        envelope = {
            "organization_id": str(organization_id),
            "event_type": payload.event_type,
            "idempotency_key": idem_key,
            "title": payload.title,
            "summary": payload.summary,
            "severity": payload.severity,
            "timestamp": now.isoformat(),
            "is_synthetic": is_synth,
            "metadata": payload.metadata,
        }
        payload_bytes = json.dumps(envelope, sort_keys=True).encode("utf-8")

        executions: List[AutomationExecutionOut] = []
        for channel in dict.fromkeys(payload.channels):
            existing = db.scalar(
                select(AutomationExecution).where(
                    AutomationExecution.organization_id == organization_id,
                    AutomationExecution.idempotency_key == idem_key,
                    AutomationExecution.channel == channel,
                )
            )
            if existing is not None:
                executions.append(_to_execution_out(existing))
                continue

            exec_status = "skipped"
            http_code: int | None = None
            retries = 0
            sig_ok = False
            err_msg: str | None = None

            if channel == "in_app":
                notif = Notification(
                    organization_id=organization_id,
                    recipient_id=None,
                    title=payload.title[:255],
                    message=payload.summary[:2000],
                    severity=payload.severity,
                    link_path="/dashboard/automation",
                )
                db.add(notif)
                exec_status = "delivered"
                sig_ok = True
            elif channel == "n8n_webhook":
                exec_status, http_code, retries, sig_ok, err_msg = _dispatch_n8n_webhook(
                    settings,
                    event_type=payload.event_type,
                    payload_bytes=payload_bytes,
                    idempotency_key=idem_key,
                )
            elif channel == "smtp":
                exec_status, err_msg = _dispatch_smtp(
                    settings,
                    subject=payload.title,
                    body=(
                        f"{payload.summary}\n\nSeverity: {payload.severity.upper()}\n"
                        f"Event: {payload.event_type}"
                    ),
                    recipient=payload.recipient_email,
                )
            elif channel == "whatsapp":
                exec_status, http_code, err_msg = _dispatch_whatsapp(
                    settings,
                    message_text=(
                        f"CyberSentinel AI [{payload.severity.upper()}]: "
                        f"{payload.title}\n{payload.summary}"
                    ),
                    recipient_phone=payload.recipient_phone,
                )

            row = AutomationExecution(
                organization_id=organization_id,
                workflow_id=wf_id,
                workflow_name=wf_name,
                event_type=payload.event_type,
                idempotency_key=idem_key,
                channel=channel,
                status=exec_status,
                signature_verified=sig_ok,
                retry_count=retries,
                http_status=http_code,
                payload_summary={
                    "title": payload.title,
                    "severity": payload.severity,
                },
                error_message=err_msg,
                is_synthetic=is_synth,
                executed_by=actor_id,
                delivered_at=now if exec_status == "delivered" else None,
            )
            db.add(row)
            db.flush()
            executions.append(_to_execution_out(row))

        if wf is not None:
            wf.last_run_at = now
            db.add(wf)

        db.commit()

        record_audit_event(
            db,
            organization_id=organization_id,
            actor_id=actor_id,
            action="AUTOMATION_WORKFLOW_TRIGGERED",
            resource_type="automation_workflow",
            resource_id=wf_id,
            ip_address=ip_address,
            metadata={
                "event_type": payload.event_type,
                "channels": payload.channels,
                "idempotency_key": idem_key,
            },
        )
        return executions

    def handle_signed_callback(
        self,
        db: Session,
        settings: Settings,
        *,
        raw_body: bytes,
        signature_header: str | None,
        payload: AutomationWebhookCallbackRequest,
    ) -> AutomationExecutionOut:
        """Accept strictly HMAC-SHA256 verified callback deliveries from n8n."""
        if not verify_webhook_signature(settings.N8N_WEBHOOK_SECRET, raw_body, signature_header):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid or missing X-CyberSentinel-Signature HMAC-SHA256 signature.",
            )

        existing = db.scalar(
            select(AutomationExecution).where(
                AutomationExecution.organization_id == payload.organization_id,
                AutomationExecution.idempotency_key == payload.idempotency_key,
                AutomationExecution.channel == payload.channel,
            )
        )
        now = datetime.now(timezone.utc)
        if existing is not None:
            existing.status = payload.status
            existing.signature_verified = True
            existing.http_status = payload.http_status
            existing.error_message = payload.error_message
            existing.delivered_at = now if payload.status == "delivered" else existing.delivered_at
            db.add(existing)
            db.commit()
            db.refresh(existing)
            return _to_execution_out(existing)

        row = AutomationExecution(
            organization_id=payload.organization_id,
            workflow_name=payload.workflow_name,
            event_type=payload.event_type,
            idempotency_key=payload.idempotency_key,
            channel=payload.channel,
            status=payload.status,
            signature_verified=True,
            http_status=payload.http_status,
            payload_summary=payload.payload_summary,
            error_message=payload.error_message,
            delivered_at=now if payload.status == "delivered" else None,
        )
        db.add(row)
        db.commit()
        db.refresh(row)
        return _to_execution_out(row)
