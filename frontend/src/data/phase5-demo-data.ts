import type {
  AlertRecord,
  CorrelationRuleRecord,
  IncidentDetailRecord,
  IncidentLifecycleStatus,
  IncidentRecord,
  ResponsePlaybookRecord,
} from "@/lib/api";

export const LIFECYCLE_STAGES: {
  key: IncidentLifecycleStatus;
  label: string;
  color: string;
}[] = [
  { key: "new", label: "New", color: "#EF4444" },
  { key: "triaged", label: "Triaged", color: "#F59E0B" },
  { key: "investigating", label: "Investigating", color: "#6366F1" },
  { key: "containment_proposed", label: "Containment Proposed", color: "#00D9FF" },
  { key: "resolved", label: "Resolved", color: "#22C55E" },
  { key: "closed", label: "Closed", color: "#64748B" },
];

export const PHASE5_DEMO_RULES: CorrelationRuleRecord[] = [
  {
    id: "dddddddd-0001-4000-8000-000000000001",
    organization_id: "11111111-1111-4111-8111-111111111111",
    name: "Multiple Failed Authentication Events",
    description:
      "Detects repeated authentication failures (SSH, PAM, Windows 4625, or Linux auth) from the same source IP or host within the window.",
    rule_type: "failed_auth",
    threshold: 3,
    time_window_seconds: 300,
    cooldown_seconds: 300,
    severity: "high",
    mitre_technique: "T1110.001",
    version: 2,
    is_enabled: true,
    auto_create_incident: true,
    incident_severity: "high",
    playbook_key: "suspicious_authentication",
    rule_query: { exclude_success: true },
    last_triggered_at: "2026-12-11T10:04:00Z",
    created_at: "2026-12-10T08:00:00Z",
    updated_at: "2026-12-11T09:30:00Z",
  },
  {
    id: "dddddddd-0001-4000-8000-000000000002",
    organization_id: "11111111-1111-4111-8111-111111111111",
    name: "Repeated Security Events From Same Source",
    description:
      "Correlates high-frequency event bursts originating from a single RFC 5737 source IP or sensor host.",
    rule_type: "repeated_source",
    threshold: 5,
    time_window_seconds: 600,
    cooldown_seconds: 300,
    severity: "medium",
    mitre_technique: "T1595",
    version: 1,
    is_enabled: true,
    auto_create_incident: false,
    incident_severity: "medium",
    playbook_key: "unusual_network_activity",
    rule_query: {},
    last_triggered_at: "2026-12-11T09:50:00Z",
    created_at: "2026-12-10T08:00:00Z",
    updated_at: "2026-12-10T08:00:00Z",
  },
  {
    id: "dddddddd-0001-4000-8000-000000000003",
    organization_id: "11111111-1111-4111-8111-111111111111",
    name: "Unexpected File Integrity Changes",
    description:
      "Flags unauthorized or unexpected file integrity modifications across monitored endpoints (Wazuh syscheck / FIM).",
    rule_type: "file_integrity",
    threshold: 1,
    time_window_seconds: 600,
    cooldown_seconds: 300,
    severity: "high",
    mitre_technique: "T1565.001",
    version: 1,
    is_enabled: true,
    auto_create_incident: true,
    incident_severity: "high",
    playbook_key: "file_integrity",
    rule_query: { ignore_verified_info: true },
    last_triggered_at: "2026-12-11T10:02:00Z",
    created_at: "2026-12-10T08:00:00Z",
    updated_at: "2026-12-10T08:00:00Z",
  },
  {
    id: "dddddddd-0001-4000-8000-000000000004",
    organization_id: "11111111-1111-4111-8111-111111111111",
    name: "Repeated High-Severity Sensor Alerts",
    description:
      "Correlates repeated high or critical telemetry detections emitted by Wazuh, Snort, Windows Event, or ML anomaly detectors.",
    rule_type: "high_severity_sensor",
    threshold: 3,
    time_window_seconds: 900,
    cooldown_seconds: 300,
    severity: "critical",
    mitre_technique: "T1190",
    version: 1,
    is_enabled: true,
    auto_create_incident: true,
    incident_severity: "critical",
    playbook_key: "unusual_network_activity",
    rule_query: {},
    last_triggered_at: null,
    created_at: "2026-12-10T08:00:00Z",
    updated_at: "2026-12-10T08:00:00Z",
  },
  {
    id: "dddddddd-0001-4000-8000-000000000005",
    organization_id: "11111111-1111-4111-8111-111111111111",
    name: "Suspicious Activity Across Registered Endpoints",
    description:
      "Detects suspicious medium/high/critical telemetry impacting registered organization assets.",
    rule_type: "endpoint_suspicious",
    threshold: 2,
    time_window_seconds: 900,
    cooldown_seconds: 300,
    severity: "high",
    mitre_technique: "T1059",
    version: 1,
    is_enabled: true,
    auto_create_incident: false,
    incident_severity: "high",
    playbook_key: "phishing_indicators",
    rule_query: { require_registered_asset: true },
    last_triggered_at: null,
    created_at: "2026-12-10T08:00:00Z",
    updated_at: "2026-12-10T08:00:00Z",
  },
];

export const PHASE5_DEMO_PLAYBOOKS: ResponsePlaybookRecord[] = [
  {
    id: "pb-0001",
    organization_id: "11111111-1111-4111-8111-111111111111",
    playbook_key: "suspicious_authentication",
    name: "Suspicious Authentication & Credential Brute-Force Response",
    category: "suspicious_authentication",
    description:
      "Defensive response for SSH/RDP/IdP brute-force bursts. Simulates session revocation & advisory lockout unless explicitly approved.",
    steps: [
      {
        step_number: 1,
        title: "Verify Source IP & Targeted Identities",
        action_type: "triage",
        description:
          "Cross-check auth.log / Event ID 4625 failures and verify MFA posture.",
        requires_approval: false,
      },
      {
        step_number: 2,
        title: "Simulate Session Revocation & Rate-Limit Rule",
        action_type: "simulated_containment",
        description:
          "Dry-run SSH/SSO lockout recommendation without mutating live hosts.",
        requires_approval: true,
      },
      {
        step_number: 3,
        title: "Human Approval Gate for Account / IP Action",
        action_type: "human_approval_gate",
        description:
          "Require explicit operator approval prior to any real containment step.",
        requires_approval: true,
      },
    ],
    is_enabled: true,
    created_at: "2026-12-10T08:00:00Z",
    updated_at: "2026-12-10T08:00:00Z",
  },
  {
    id: "pb-0002",
    organization_id: "11111111-1111-4111-8111-111111111111",
    playbook_key: "file_integrity",
    name: "Unexpected File Integrity Change Triage",
    category: "file_integrity",
    description:
      "Non-destructive forensic triage for Wazuh syscheck / FIM alerts highlighting unexpected file tampering.",
    steps: [
      {
        step_number: 1,
        title: "Compare SHA-256 Digest Against Baseline",
        action_type: "triage",
        description: "Check modified digest against approved deployment records.",
        requires_approval: false,
      },
      {
        step_number: 2,
        title: "Simulate Host Quarantine Flag",
        action_type: "simulated_containment",
        description: "Record dry-run quarantine state without isolating live agents.",
        requires_approval: true,
      },
      {
        step_number: 3,
        title: "Human Approval for Controlled Remediation",
        action_type: "human_approval_gate",
        description: "Require admin approval before restoring verified system binaries.",
        requires_approval: true,
      },
    ],
    is_enabled: true,
    created_at: "2026-12-10T08:00:00Z",
    updated_at: "2026-12-10T08:00:00Z",
  },
  {
    id: "pb-0003",
    organization_id: "11111111-1111-4111-8111-111111111111",
    playbook_key: "phishing_indicators",
    name: "Phishing Indicator & Suspicious Payload Triage",
    category: "phishing_indicators",
    description:
      "Defensive triage for credential-harvesting links, malicious attachments, and follow-on endpoint telemetry.",
    steps: [
      {
        step_number: 1,
        title: "Extract & Defang Indicator Artifacts",
        action_type: "triage",
        description: "Normalize sender domains, URLs, and attachment SHA-256 hashes.",
        requires_approval: false,
      },
      {
        step_number: 2,
        title: "Simulate Mailbox Purge & DNS Sinkhole Advisory",
        action_type: "simulated_containment",
        description: "Stage dry-run email quarantine scope without automatic deletion.",
        requires_approval: true,
      },
      {
        step_number: 3,
        title: "Human Approval for Domain Blocklist Update",
        action_type: "human_approval_gate",
        description: "Require explicit sign-off prior to DNS/OAuth revocation actions.",
        requires_approval: true,
      },
    ],
    is_enabled: true,
    created_at: "2026-12-10T08:00:00Z",
    updated_at: "2026-12-10T08:00:00Z",
  },
  {
    id: "pb-0004",
    organization_id: "11111111-1111-4111-8111-111111111111",
    playbook_key: "unusual_network_activity",
    name: "Unusual Network Activity & Egress Anomaly Response",
    category: "unusual_network_activity",
    description:
      "Structured investigation and simulated egress throttling workflow for Snort NIDS alerts and anomalous transfers.",
    steps: [
      {
        step_number: 1,
        title: "Profile Top Talkers & Snort Signatures",
        action_type: "triage",
        description: "Inspect RFC 5737 test source/dest flows and protocol anomalies.",
        requires_approval: false,
      },
      {
        step_number: 2,
        title: "Simulate Egress ACL & Flow Throttling",
        action_type: "simulated_containment",
        description: "Generate dry-run ACL candidate without pushing router changes.",
        requires_approval: true,
      },
      {
        step_number: 3,
        title: "Human Approval for Perimeter ACL Change",
        action_type: "human_approval_gate",
        description: "Require admin approval before scheduling perimeter ACL updates.",
        requires_approval: true,
      },
    ],
    is_enabled: true,
    created_at: "2026-12-10T08:00:00Z",
    updated_at: "2026-12-10T08:00:00Z",
  },
];

export const PHASE5_DEMO_ALERTS: AlertRecord[] = [
  {
    id: "ffffffff-0001-4000-8000-000000000001",
    organization_id: "11111111-1111-4111-8111-111111111111",
    asset_id: "aaaaaaaa-0001-4000-8000-000000000001",
    event_id: "eeeeeeee-0001-4000-8000-000000000001",
    rule_id: "dddddddd-0001-4000-8000-000000000001",
    rule_version: 2,
    source: "linux_auth",
    alert_category: "suspicious_authentication",
    title: "[Synthetic] Multiple Failed Authentication Events: 192.0.2.10",
    description:
      "Rule 'Multiple Failed Authentication Events' (v2) matched 4 synthetic events on 192.0.2.10 within 300s.",
    severity: "critical",
    status: "escalated",
    confidence_score: 0.92,
    ml_anomaly_score: 0.92,
    dedup_key: "syn-auth-192-0-2-10",
    linked_event_ids: ["DEMO-002", "SYN-AUTH-02", "SYN-AUTH-03", "SYN-AUTH-04"],
    assigned_to: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa2",
    assigned_to_name: "SOC Analyst (Demo)",
    analyst_notes:
      "Auto-escalated synthetic SSH probe pattern using RFC 5737 IP 192.0.2.10.",
    is_false_positive: false,
    false_positive_reason: null,
    is_synthetic: true,
    detected_at: "2026-12-11T10:04:00Z",
    updated_at: "2026-12-11T10:05:00Z",
  },
  {
    id: "ffffffff-0001-4000-8000-000000000002",
    organization_id: "11111111-1111-4111-8111-111111111111",
    asset_id: "aaaaaaaa-0001-4000-8000-000000000001",
    event_id: "eeeeeeee-0001-4000-8000-000000000002",
    rule_id: "dddddddd-0001-4000-8000-000000000003",
    rule_version: 1,
    source: "wazuh",
    alert_category: "file_integrity",
    title: "[Synthetic] Unexpected File Integrity Changes: test-ubuntu",
    description:
      "Wazuh FIM reported unexpected modification event DEMO-003 on registered host test-ubuntu.",
    severity: "high",
    status: "triaged",
    confidence_score: 0.84,
    ml_anomaly_score: 0.84,
    dedup_key: "syn-fim-test-ubuntu",
    linked_event_ids: ["DEMO-003"],
    assigned_to: null,
    assigned_to_name: null,
    analyst_notes: null,
    is_false_positive: false,
    false_positive_reason: null,
    is_synthetic: true,
    detected_at: "2026-12-11T10:02:00Z",
    updated_at: "2026-12-11T10:02:00Z",
  },
  {
    id: "ffffffff-0001-4000-8000-000000000003",
    organization_id: "11111111-1111-4111-8111-111111111111",
    asset_id: null,
    event_id: null,
    rule_id: "dddddddd-0001-4000-8000-000000000002",
    rule_version: 1,
    source: "snort",
    alert_category: "repeated_source_activity",
    title: "[Synthetic] Repeated Security Events From Same Source: 198.51.100.25",
    description:
      "5 Snort discovery events observed from RFC 5737 documentation IP 198.51.100.25 within 600s.",
    severity: "medium",
    status: "new",
    confidence_score: 0.74,
    ml_anomaly_score: 0.74,
    dedup_key: "syn-src-198-51-100-25",
    linked_event_ids: ["BURST-1", "BURST-2", "BURST-3", "BURST-4", "BURST-5"],
    assigned_to: null,
    assigned_to_name: null,
    analyst_notes: null,
    is_false_positive: false,
    false_positive_reason: null,
    is_synthetic: true,
    detected_at: "2026-12-11T09:50:00Z",
    updated_at: "2026-12-11T09:50:00Z",
  },
];

export const PHASE5_DEMO_INCIDENTS: IncidentRecord[] = [
  {
    id: "99999999-0001-4000-8000-000000000001",
    organization_id: "11111111-1111-4111-8111-111111111111",
    case_number: "INC-2026-0041",
    title: "[Synthetic] Correlated SSH Brute-Force Campaign on test-ubuntu",
    summary:
      "Auto-escalated from correlation rule 'Multiple Failed Authentication Events' (v2) on RFC 5737 test IP 192.0.2.10.",
    severity: "critical",
    status: "investigating",
    assigned_to: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa2",
    assigned_to_name: "SOC Analyst (Demo)",
    created_by: null,
    source_alert_id: "ffffffff-0001-4000-8000-000000000001",
    correlation_rule_id: "dddddddd-0001-4000-8000-000000000001",
    linked_alerts_count: 1,
    is_synthetic: true,
    resolved_at: null,
    closed_at: null,
    created_at: "2026-12-11T10:04:10Z",
    updated_at: "2026-12-11T10:15:00Z",
  },
  {
    id: "99999999-0001-4000-8000-000000000002",
    organization_id: "11111111-1111-4111-8111-111111111111",
    case_number: "INC-2026-0042",
    title: "[Synthetic] Unexpected File Integrity Modification on test-ubuntu",
    summary: "Correlated Wazuh syscheck alert waiting in containment proposed stage.",
    severity: "high",
    status: "containment_proposed",
    assigned_to: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa2",
    assigned_to_name: "SOC Analyst (Demo)",
    created_by: null,
    source_alert_id: "ffffffff-0001-4000-8000-000000000002",
    correlation_rule_id: "dddddddd-0001-4000-8000-000000000003",
    linked_alerts_count: 1,
    is_synthetic: true,
    resolved_at: null,
    closed_at: null,
    created_at: "2026-12-11T10:02:10Z",
    updated_at: "2026-12-11T10:22:00Z",
  },
  {
    id: "99999999-0001-4000-8000-000000000003",
    organization_id: "11111111-1111-4111-8111-111111111111",
    case_number: "INC-2026-0039",
    title: "[Synthetic] Resolved Perimeter Port Scan Simulation",
    summary: "Completed simulated egress throttle verification and post-incident review.",
    severity: "medium",
    status: "resolved",
    assigned_to: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa1",
    assigned_to_name: "Lead Responder (Demo)",
    created_by: null,
    source_alert_id: null,
    correlation_rule_id: null,
    linked_alerts_count: 0,
    is_synthetic: true,
    resolved_at: "2026-12-10T17:40:00Z",
    closed_at: null,
    created_at: "2026-12-10T16:10:00Z",
    updated_at: "2026-12-10T17:40:00Z",
  },
];

export const DEMO_INCIDENTS_STORAGE_KEY = "cybersentinel_demo_incidents_v1";

export interface StoredDemoIncidentMeta {
  category?: string;
  affected_asset?: string;
  detection_source?: string;
  investigation_notes?: string;
  tags?: string[];
}

export interface StoredDemoIncidentEntry {
  record: IncidentRecord;
  meta: StoredDemoIncidentMeta;
}

export function loadStoredDemoIncidents(): StoredDemoIncidentEntry[] {
  if (typeof window === "undefined") return [];
  try {
    const raw = window.localStorage.getItem(DEMO_INCIDENTS_STORAGE_KEY);
    if (!raw) return [];
    const parsed = JSON.parse(raw) as unknown;
    if (!Array.isArray(parsed)) return [];
    return parsed.filter(
      (item): item is StoredDemoIncidentEntry =>
        Boolean(item) &&
        typeof item === "object" &&
        "record" in item &&
        Boolean((item as StoredDemoIncidentEntry).record?.is_synthetic)
    );
  } catch {
    return [];
  }
}

export function loadCombinedDemoIncidents(): IncidentRecord[] {
  const custom = loadStoredDemoIncidents().map((item) => item.record);
  const customIds = new Set(custom.map((item) => item.id));
  return [...custom, ...PHASE5_DEMO_INCIDENTS.filter((item) => !customIds.has(item.id))];
}

export function saveStoredDemoIncident(
  record: IncidentRecord,
  meta: StoredDemoIncidentMeta
): void {
  if (typeof window === "undefined") return;
  try {
    const existing = loadStoredDemoIncidents().filter(
      (item) => item.record.id !== record.id
    );
    const updated: StoredDemoIncidentEntry[] = [
      { record: { ...record, is_synthetic: true }, meta },
      ...existing,
    ].slice(0, 50);
    window.localStorage.setItem(DEMO_INCIDENTS_STORAGE_KEY, JSON.stringify(updated));
  } catch {
    // Ignore storage quota errors in restricted browsing contexts.
  }
}

export function buildDemoIncidentDetail(incidentId: string): IncidentDetailRecord | null {
  const storedEntry = loadStoredDemoIncidents().find(
    (item) => item.record.id === incidentId
  );
  const base =
    storedEntry?.record ??
    PHASE5_DEMO_INCIDENTS.find((i) => i.id === incidentId) ??
    PHASE5_DEMO_INCIDENTS[0];
  if (!base) return null;

  const meta = storedEntry?.meta;
  const linkedAlerts = PHASE5_DEMO_ALERTS.filter((a) => a.id === base.source_alert_id);
  const initialMetadata: Record<string, unknown> = { synthetic: true };
  if (meta?.category) initialMetadata.category = meta.category;
  if (meta?.affected_asset) initialMetadata.affected_asset = meta.affected_asset;
  if (meta?.detection_source) initialMetadata.detection_source = meta.detection_source;
  if (meta?.tags && meta.tags.length > 0) initialMetadata.tags = meta.tags;

  const notes = meta?.investigation_notes
    ? [
        {
          id: "note-initial",
          incident_id: base.id,
          author_id: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa2",
          author_name: base.assigned_to_name ?? "SOC Analyst (Demo)",
          content: meta.investigation_notes,
          is_pinned: true,
          created_at: base.created_at,
          updated_at: base.created_at,
        },
      ]
    : [
        {
          id: "note-1",
          incident_id: base.id,
          author_id: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa2",
          author_name: "SOC Analyst (Demo)",
          content:
            "Verified RFC 5737 synthetic telemetry source (192.0.2.10). Ready for simulated defensive playbook execution.",
          is_pinned: true,
          created_at: base.updated_at,
          updated_at: base.updated_at,
        },
      ];

  return {
    ...base,
    resolution_summary:
      base.status === "resolved" || base.status === "closed"
        ? "Simulated containment validated with zero production impact."
        : null,
    post_incident_review:
      base.status === "resolved" || base.status === "closed"
        ? "Post-incident review confirmed synthetic workflow coverage."
        : null,
    root_cause:
      base.status === "resolved" || base.status === "closed"
        ? "RFC 5737 synthetic probe dataset."
        : null,
    lessons_learned:
      base.status === "resolved" || base.status === "closed"
        ? "Maintain 5-minute correlation window and simulated containment verification."
        : null,
    evidence_refs: storedEntry
      ? []
      : [
          {
            id: "evd-demo-1",
            title: "sample_events.json (RFC 5737 Synthetic Slice)",
            artifact_type: "log_bundle",
            reference: "security-lab/sample-logs/sample_events.json",
            sha256_hash:
              "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            notes: "Demonstration log bundle hash (non-production synthetic events).",
            attached_at: base.created_at,
          },
        ],
    allowed_transitions: [
      "new",
      "triaged",
      "investigating",
      "containment_proposed",
      "resolved",
      "closed",
    ],
    linked_alerts: linkedAlerts,
    timeline: [
      {
        id: "tl-1",
        incident_id: base.id,
        actor_id: null,
        actor_name: storedEntry ? "Manual Creation (Demo)" : "System / Correlation",
        event_type: storedEntry ? "INCIDENT_CREATED" : "INCIDENT_AUTO_CREATED",
        description: `Case ${base.case_number} initialized in synthetic demonstration mode${meta?.category ? ` (Category: ${meta.category})` : ""}${meta?.affected_asset ? ` · Asset: ${meta.affected_asset}` : ""}.`,
        metadata: initialMetadata,
        occurred_at: base.created_at,
      },
      ...(storedEntry
        ? []
        : [
            {
              id: "tl-2",
              incident_id: base.id,
              actor_id: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa2",
              actor_name: "SOC Analyst (Demo)",
              event_type: "STATUS_TRANSITION",
              description: `Lifecycle stage transitioned to '${base.status}'.`,
              metadata: { to_status: base.status },
              occurred_at: base.updated_at,
            },
          ]),
    ],
    notes,
    playbook_executions: storedEntry
      ? []
      : [
          {
            id: "exec-demo-1",
            incident_id: base.id,
            playbook_key: "suspicious_authentication",
            action_name: "Suspicious Authentication & Credential Brute-Force Response",
            target: "192.0.2.10",
            execution_mode: "simulated",
            status: "simulated_completed",
            requires_human_approval: true,
            approved_by: null,
            approved_by_name: null,
            approved_at: null,
            executed_by: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa2",
            executed_by_name: "SOC Analyst (Demo)",
            result_summary:
              "[SIMULATED] Executed 3 defensive steps against RFC 5737 synthetic target '192.0.2.10'.",
            safety_notice:
              "SIMULATED CONTAINMENT ONLY — Default non-destructive simulation completed. No host deletion, account lockout, or automated firewall blocking was executed.",
            created_at: base.updated_at,
          },
        ],
    audit_history: [
      {
        id: "aud-1",
        organization_id: base.organization_id,
        actor_id: null,
        action: storedEntry ? "INCIDENT_CREATED" : "INCIDENT_AUTO_CREATED",
        resource_type: "incident",
        resource_id: base.id,
        outcome: "allowed",
        metadata: {
          case_number: base.case_number,
          simulated: true,
          ...(meta?.tags?.length ? { tags: meta.tags } : {}),
        },
        created_at: base.created_at,
      },
    ],
  };
}
