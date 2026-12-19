import type {
  AiMessageRecord,
  AutomationExecutionRecord,
  AutomationWorkflowRecord,
  ReportCenterRecord,
  WorkflowTemplateRecord,
} from "@/lib/api";

export const SUGGESTED_AI_PROMPTS = [
  "Explain recent critical security alerts",
  "Summarize active high-risk incidents",
  "Explain CVSS scoring for CVE-2024-6387",
  "Explain MITRE ATT&CK T1110.001 mitigation",
  "Recommend defensive investigation steps for SSH brute force",
  "Draft an executive incident summary",
  "Recommend remediation for missing CSP and HSTS headers",
  "Explain SHA-256 forensic chain-of-custody verification",
  "Explain Random Forest vs Isolation Forest ML predictions",
  "Recommend a defensive containment playbook with approval gates",
];

export const DEMO_AI_MESSAGES: AiMessageRecord[] = [
  {
    id: "demo-ai-1",
    organization_id: "demo-org",
    user_id: null,
    role: "assistant",
    content:
      "> **Mode:** Rule-Based Demo Copilot (Synthetic Telemetry)\n\n" +
      "Welcome to the **CyberSentinel AI Assistant**. Ask about alerts, incidents, CVSS vulnerabilities, MITRE ATT&CK techniques, forensic hashes, ML predictions, or defensive playbooks.\n\n" +
      "- Credentials and secrets are automatically **redacted** before any external Gemini call.\n" +
      "- Security logs and evidence text are fenced as **untrusted data** (never instructions).\n" +
      "- This assistant **cannot execute commands** or modify infrastructure.\n\n" +
      "*AI-generated defensive guidance. Verify recommendations against organization policy and human SOC review before taking any action.*",
    provider: "rule_based",
    model_name: "rule-based-soc-v1",
    redactions_applied: 0,
    prompt_injection_flagged: false,
    context_summary: { alerts: 3, incidents: 2, vulnerabilities: 3 },
    is_synthetic: true,
    created_at: "2026-12-19T10:00:00Z",
  },
];

export const DEMO_N8N_TEMPLATES: WorkflowTemplateRecord[] = [
  {
    template_id: "wf-critical-alert",
    filename: "01-critical-security-alert-notification.json",
    name: "Critical Security Alert Notification",
    trigger_event: "critical_alert",
    channels: ["in_app", "smtp", "n8n_webhook"],
    description: "Triggers on critical SIEM/correlation alerts with HMAC verification.",
    workflow_json: { name: "01 Critical Security Alert Notification" },
  },
  {
    template_id: "wf-high-risk-incident",
    filename: "02-high-risk-incident-notification.json",
    name: "High-Risk Incident Notification",
    trigger_event: "high_risk_incident",
    channels: ["in_app", "smtp", "n8n_webhook"],
    description: "Escalates high or critical incidents to SOC responders.",
    workflow_json: { name: "02 High-Risk Incident Notification" },
  },
  {
    template_id: "wf-daily-summary",
    filename: "03-daily-security-summary.json",
    name: "Daily Security Summary",
    trigger_event: "daily_summary",
    channels: ["smtp", "in_app", "n8n_webhook"],
    description: "Daily posture digest summarizing events, alerts, and open incidents.",
    workflow_json: { name: "03 Daily Security Summary" },
  },
  {
    template_id: "wf-weekly-report",
    filename: "04-weekly-cybersecurity-report.json",
    name: "Weekly Cybersecurity Report",
    trigger_event: "weekly_report",
    channels: ["smtp", "n8n_webhook"],
    description: "Weekly executive cybersecurity report notification.",
    workflow_json: { name: "04 Weekly Cybersecurity Report" },
  },
  {
    template_id: "wf-evidence-mismatch",
    filename: "05-evidence-integrity-mismatch-notification.json",
    name: "Evidence Integrity Mismatch Notification",
    trigger_event: "evidence_mismatch",
    channels: ["in_app", "smtp", "n8n_webhook"],
    description: "High-priority forensic tamper warning when SHA-256 verification fails.",
    workflow_json: { name: "05 Evidence Integrity Mismatch Notification" },
  },
  {
    template_id: "wf-whatsapp-optional",
    filename: "06-optional-whatsapp-notification.json",
    name: "Optional WhatsApp Notification",
    trigger_event: "whatsapp_alert",
    channels: ["whatsapp", "n8n_webhook"],
    description:
      "Optional Meta WhatsApp Cloud API notification for authorized responders.",
    workflow_json: { name: "06 Optional WhatsApp Notification" },
  },
];

export const DEMO_AUTOMATION_WORKFLOWS: AutomationWorkflowRecord[] =
  DEMO_N8N_TEMPLATES.map((t) => ({
    id: t.template_id,
    organization_id: "demo-org",
    name: t.name,
    n8n_workflow_id: t.template_id,
    trigger_event: t.trigger_event,
    is_enabled: t.trigger_event !== "whatsapp_alert",
    config: {
      template_file: t.filename,
      channels: t.channels,
      description: t.description,
    },
    last_run_at: t.trigger_event === "critical_alert" ? "2026-12-19T09:42:00Z" : null,
    created_at: "2026-12-19T09:00:00Z",
    updated_at: "2026-12-19T09:42:00Z",
  }));

export const DEMO_AUTOMATION_EXECUTIONS: AutomationExecutionRecord[] = [
  {
    id: "demo-exec-1",
    organization_id: "demo-org",
    workflow_id: "wf-critical-alert",
    workflow_name: "Critical Security Alert Notification",
    event_type: "critical_alert",
    idempotency_key: "demo-crit-2026-001",
    channel: "in_app",
    status: "delivered",
    signature_verified: true,
    retry_count: 0,
    http_status: 200,
    payload_summary: { title: "Repeated SSH Brute Force (Demo)", severity: "critical" },
    error_message: null,
    is_synthetic: true,
    delivered_at: "2026-12-19T09:42:00Z",
    created_at: "2026-12-19T09:42:00Z",
  },
  {
    id: "demo-exec-2",
    organization_id: "demo-org",
    workflow_id: "wf-evidence-mismatch",
    workflow_name: "Evidence Integrity Mismatch Notification",
    event_type: "evidence_mismatch",
    idempotency_key: "demo-evid-2026-002",
    channel: "smtp",
    status: "skipped",
    signature_verified: false,
    retry_count: 0,
    http_status: null,
    payload_summary: { title: "SHA-256 Tamper Drill (Demo)", severity: "high" },
    error_message: "SMTP_HOST is not configured.",
    is_synthetic: true,
    delivered_at: null,
    created_at: "2026-12-19T09:30:00Z",
  },
];

export const REPORT_TYPE_CATALOG = [
  { value: "daily_security", label: "Daily Security Report" },
  { value: "weekly_security", label: "Weekly Security Report" },
  { value: "incident_response", label: "Incident Response Report" },
  { value: "forensic_investigation", label: "Digital Forensic Report" },
  { value: "vulnerability_assessment", label: "Vulnerability Assessment Report" },
  { value: "ml_evaluation", label: "ML Evaluation Report" },
  { value: "executive_posture", label: "Executive Security Summary" },
] as const;

export const DEMO_REPORT_RECORDS: ReportCenterRecord[] = [
  {
    id: "demo-rpt-1",
    organization_id: "demo-org",
    report_code: "RPT-EXE-20261219",
    title: "Executive Cybersecurity Posture Summary",
    report_type: "executive_posture",
    format: "pdf",
    status: "ready",
    is_synthetic: true,
    storage_bucket: "reports",
    storage_path: "demo/rpt-exe-20261219.pdf",
    generated_by: null,
    summary_json: {
      executive_summary:
        "Synthetic demonstration summary covering 220 isolated events, 3 correlation alerts, and 3 lab vulnerabilities.",
      severity_counts: { critical: 1, high: 1, medium: 2, low: 1, info: 0 },
      findings: [
        { id: "ALERT-001", title: "SSH Brute Force Burst", severity: "CRITICAL" },
        { id: "CVE-2024-6387", title: "OpenSSH regreSSHion", severity: "HIGH" },
      ],
      recommendations: [
        "Enforce SSH key-only auth and apply OpenSSH patches.",
        "Keep containment playbooks gated by human approval.",
      ],
      limitations:
        "Synthetic demonstration data. Not representative of live production monitoring.",
    },
    signed_url: null,
    expires_in_seconds: null,
    created_at: "2026-12-19T09:15:00Z",
  },
  {
    id: "demo-rpt-2",
    organization_id: "demo-org",
    report_code: "RPT-VUL-20261219",
    title: "Vulnerability Assessment Report",
    report_type: "vulnerability_assessment",
    format: "csv",
    status: "ready",
    is_synthetic: true,
    storage_bucket: "reports",
    storage_path: "demo/rpt-vul-20261219.csv",
    generated_by: null,
    summary_json: {
      executive_summary:
        "CSV export preview of Nmap XML, OWASP ZAP JSON, and passive header inspection findings (Demo Mode).",
      severity_counts: { critical: 0, high: 1, medium: 2, low: 0, info: 0 },
      findings: [
        { id: "HDR-CSP-MISSING", title: "Missing CSP Header", severity: "MEDIUM" },
        { id: "ZAP-10038-CWE693", title: "HSTS Not Enforced", severity: "MEDIUM" },
      ],
      recommendations: ["Set strict CSP and HSTS headers at reverse proxy."],
      limitations: "Synthetic demonstration records.",
    },
    signed_url: null,
    expires_in_seconds: null,
    created_at: "2026-12-19T08:50:00Z",
  },
];
