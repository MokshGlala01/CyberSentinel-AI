import type {
  DashboardMetricsPayload,
  NormalizedSecurityEvent,
  SecurityEventDetail,
} from "@/lib/api";

const DOC_SOURCE_NETS = ["192.0.2.", "198.51.100.", "203.0.113."] as const;
const DOC_DEST_NET = "198.51.100.";

const DEMO_TEMPLATES = [
  {
    source: "wazuh",
    protocol: "TCP",
    category: "host_intrusion",
    severity: "high",
    ruleId: "5712",
    description: "SSH PAM brute-force authentication attempt",
    tactic: "Credential Access",
    technique: "T1110.001",
  },
  {
    source: "snort",
    protocol: "TCP",
    category: "network_intrusion",
    severity: "critical",
    ruleId: "1:2019401:5",
    description: "ET EXPLOIT SQL Injection UNION SELECT probe",
    tactic: "Initial Access",
    technique: "T1190",
  },
  {
    source: "linux_auth",
    protocol: "SSH",
    category: "authentication_failure",
    severity: "medium",
    ruleId: "LNX-AUTH-FAIL",
    description: "Failed password for invalid user admin",
    tactic: "Credential Access",
    technique: "T1110",
  },
  {
    source: "windows_event",
    protocol: "HOST",
    category: "Security",
    severity: "critical",
    ruleId: "WinEvent-4688",
    description: "Encoded PowerShell child process execution",
    tactic: "Execution",
    technique: "T1059.001",
  },
  {
    source: "ml_engine",
    protocol: "TLS",
    category: "anomaly_detection",
    severity: "high",
    ruleId: "ML-IFOREST-01",
    description: "IsolationForest flagged outbound byte volume spike",
    tactic: "Exfiltration",
    technique: "T1041",
  },
  {
    source: "nmap",
    protocol: "TCP",
    category: "network_discovery",
    severity: "low",
    ruleId: "NMAP-SYN-SCAN",
    description: "SYN port sweep detected across DMZ subnet",
    tactic: "Discovery",
    technique: "T1046",
  },
  {
    source: "owasp_zap",
    protocol: "HTTPS",
    category: "web_dast",
    severity: "medium",
    ruleId: "ZAP-10038",
    description: "Missing Content-Security-Policy header on portal endpoint",
    tactic: "Initial Access",
    technique: "T1189",
  },
  {
    source: "wazuh",
    protocol: "HOST",
    category: "file_integrity",
    severity: "info",
    ruleId: "550",
    description: "Integrity checksum verified on /etc/sshd_config",
    tactic: "Persistence",
    technique: "T1543",
  },
] as const;

const DEMO_HOSTS = [
  "demo-auth-01",
  "demo-edge-fw-02",
  "demo-db-replica-03",
  "demo-win-ws-019",
  "demo-portal-staging",
  "demo-k8s-node-04",
] as const;

const DEMO_ORG_ID = "11111111-1111-4111-8111-111111111111";

/**
 * Isolated 220-event synthetic dataset using strictly RFC 5737
 * documentation IP ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24).
 */
export const SYNTHETIC_DEMO_EVENTS: SecurityEventDetail[] = Array.from(
  { length: 220 },
  (_, idx) => {
    const tpl = DEMO_TEMPLATES[idx % DEMO_TEMPLATES.length];
    const srcNet = DOC_SOURCE_NETS[idx % DOC_SOURCE_NETS.length];
    const srcIp = `${srcNet}${10 + (idx % 200)}`;
    const dstIp = `${DOC_DEST_NET}${10 + ((idx * 3) % 40)}`;
    const hostname = DEMO_HOSTS[idx % DEMO_HOSTS.length];
    const anchorMs = Date.UTC(2026, 11, 10, 18, 0, 0) - idx * 6 * 60 * 1000;
    const timestamp = new Date(anchorMs).toISOString();
    const id = `00000000-0000-4000-8000-${String(idx + 1).padStart(12, "0")}`;

    return {
      id,
      timestamp,
      organization_id: DEMO_ORG_ID,
      source: tpl.source,
      hostname,
      source_ip: srcIp,
      destination_ip: dstIp,
      protocol: tpl.protocol,
      event_category: tpl.category,
      severity: tpl.severity,
      rule_id: tpl.ruleId,
      description: `[SYNTHETIC DEMO #${String(idx + 1).padStart(3, "0")}] ${tpl.description} on ${hostname}`,
      raw_event_ref: `synthetic-demo-${String(idx + 1).padStart(4, "0")}`,
      ingest_source_type: "synthetic",
      is_synthetic: true,
      mitre_tactic: tpl.tactic,
      mitre_technique: tpl.technique,
      dedup_hash: `demo-sha256-${String(idx + 1).padStart(8, "0")}`,
      ingested_at: timestamp,
      raw_payload: {
        synthetic: true,
        rfc5737_reserved: true,
        sequence: idx + 1,
        source_ip: srcIp,
        destination_ip: dstIp,
        hostname,
        rule_id: tpl.ruleId,
      },
    };
  }
);

export function buildDemoDashboardFallback(): DashboardMetricsPayload {
  const sevCounts: Record<string, number> = {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    info: 0,
  };
  const sourceCounts: Record<string, number> = {};
  const trendMap = new Map<string, { total: number; crit: number }>();

  for (const evt of SYNTHETIC_DEMO_EVENTS) {
    sevCounts[evt.severity] = (sevCounts[evt.severity] ?? 0) + 1;
    sourceCounts[evt.source] = (sourceCounts[evt.source] ?? 0) + 1;

    const dt = new Date(evt.timestamp);
    const bucket = `${String(dt.getUTCMonth() + 1).padStart(2, "0")}-${String(dt.getUTCDate()).padStart(2, "0")} ${String(dt.getUTCHours()).padStart(2, "0")}:00`;
    const cur = trendMap.get(bucket) ?? { total: 0, crit: 0 };
    cur.total += 1;
    if (evt.severity === "critical" || evt.severity === "high") {
      cur.crit += 1;
    }
    trendMap.set(bucket, cur);
  }

  const eventTrends = Array.from(trendMap.entries())
    .sort(([a], [b]) => a.localeCompare(b))
    .slice(-12)
    .map(([bucket, vals]) => ({
      bucket,
      total: vals.total,
      critical_or_high: vals.crit,
    }));

  const recentEvents: NormalizedSecurityEvent[] = SYNTHETIC_DEMO_EVENTS.slice(0, 10).map(
    (evt) => ({
      id: evt.id,
      timestamp: evt.timestamp,
      organization_id: evt.organization_id,
      source: evt.source,
      hostname: evt.hostname,
      source_ip: evt.source_ip,
      destination_ip: evt.destination_ip,
      protocol: evt.protocol,
      event_category: evt.event_category,
      severity: evt.severity,
      rule_id: evt.rule_id,
      description: evt.description,
      raw_event_ref: evt.raw_event_ref,
      ingest_source_type: evt.ingest_source_type,
      is_synthetic: evt.is_synthetic,
    })
  );

  return {
    organization_id: DEMO_ORG_ID,
    dataset_mode: "synthetic",
    is_realtime_monitoring: false,
    monitoring_notice:
      "Offline Demo Mode: displaying 220 isolated synthetic events using RFC 5737 documentation IPs (not real-time monitoring).",
    total_events: SYNTHETIC_DEMO_EVENTS.length,
    critical_alerts: sevCounts.critical,
    active_incidents: 4,
    resolved_incidents: 12,
    monitored_endpoints: 4,
    security_posture_score: 76,
    severity_distribution: [
      { name: "Critical", value: sevCounts.critical },
      { name: "High", value: sevCounts.high },
      { name: "Medium", value: sevCounts.medium },
      { name: "Low", value: sevCounts.low },
      { name: "Info", value: sevCounts.info },
    ],
    source_distribution: sourceCounts,
    event_trends: eventTrends,
    active_endpoints: [
      {
        id: "ep-1",
        hostname: "demo-auth-01",
        ip_address: "192.0.2.15",
        os_family: "Ubuntu 24.04 LTS",
        asset_type: "server",
        criticality: "critical",
        status: "active",
      },
      {
        id: "ep-2",
        hostname: "demo-edge-fw-02",
        ip_address: "198.51.100.10",
        os_family: "Hardened Linux",
        asset_type: "firewall",
        criticality: "critical",
        status: "active",
      },
      {
        id: "ep-3",
        hostname: "demo-win-ws-019",
        ip_address: "203.0.113.42",
        os_family: "Windows 11 Enterprise",
        asset_type: "workstation",
        criticality: "high",
        status: "isolated",
      },
      {
        id: "ep-4",
        hostname: "demo-db-replica-03",
        ip_address: "198.51.100.28",
        os_family: "Debian 12",
        asset_type: "server",
        criticality: "high",
        status: "active",
      },
    ],
    recent_security_activity: recentEvents,
  };
}
