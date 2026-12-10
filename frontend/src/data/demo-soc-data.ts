export type SeverityLevel = "critical" | "high" | "medium" | "low" | "info";

export interface SecurityEventRow {
  id: string;
  timestamp: string;
  source: "Wazuh" | "Snort" | "ML Engine" | "OWASP ZAP" | "Nmap";
  host: string;
  srcIp: string;
  eventType: string;
  mitreId: string;
  severity: SeverityLevel;
  anomalyScore: number;
  rawLog: string;
}

export interface EndpointItem {
  id: string;
  hostname: string;
  ip: string;
  os: string;
  agentVersion: string;
  status: "healthy" | "warning" | "isolated";
  cpuPercent: number;
  memoryPercent: number;
  lastHeartbeat: string;
  openAlerts: number;
}

export interface MitreTechniqueItem {
  id: string;
  tactic: string;
  technique: string;
  detections: number;
  coverage: number;
  severity: SeverityLevel;
}

export interface IncidentItem {
  id: string;
  title: string;
  severity: SeverityLevel;
  status: "open" | "investigating" | "contained" | "resolved";
  assignee: string;
  slaRemaining: string;
  affectedAssets: number;
  updatedAt: string;
}

export interface ForensicEvidenceItem {
  id: string;
  incidentId: string;
  name: string;
  type: "PCAP" | "Memory Dump" | "Log Bundle" | "ZAP Report";
  sha256: string;
  size: string;
  collectedBy: string;
  collectedAt: string;
  verified: boolean;
}

export interface ThreatIntelIoc {
  id: string;
  indicator: string;
  type: "IPv4" | "Domain" | "SHA-256" | "URL";
  confidence: number;
  malwareFamily: string;
  source: string;
  firstSeen: string;
}

export interface VulnerabilityItem {
  cve: string;
  package: string;
  asset: string;
  cvss: number;
  severity: SeverityLevel;
  status: "open" | "patching" | "mitigated";
}

export interface ScanJobItem {
  id: string;
  tool: "Nmap" | "OWASP ZAP";
  target: string;
  profile: string;
  status: "completed" | "scheduled" | "queued";
  findings: number;
  duration: string;
  startedAt: string;
}

export interface PlaybookItem {
  id: string;
  name: string;
  trigger: string;
  actions: string[];
  status: "active" | "standby";
  runs24h: number;
  avgLatency: string;
}

export interface RbacUserItem {
  id: string;
  name: string;
  email: string;
  role: "Admin" | "SOC Analyst" | "Incident Responder" | "Viewer";
  mfaEnabled: boolean;
  lastActive: string;
}

export interface AuditLogItem {
  id: string;
  timestamp: string;
  actor: string;
  action: string;
  resource: string;
  outcome: "allowed" | "blocked";
  ip: string;
}

export const DEMO_KPIS = {
  totalSecurityEvents: 148920,
  criticalAlerts: 14,
  activeIncidents: 5,
  monitoredEndpoints: 342,
  resolvedIncidents: 128,
  securityPostureScore: 89,
};

export const THREAT_ACTIVITY_24H = [
  { time: "00:00", wazuh: 42, snort: 29, mlAnomalies: 6 },
  { time: "03:00", wazuh: 38, snort: 24, mlAnomalies: 4 },
  { time: "06:00", wazuh: 51, snort: 35, mlAnomalies: 9 },
  { time: "09:00", wazuh: 84, snort: 62, mlAnomalies: 17 },
  { time: "12:00", wazuh: 112, snort: 79, mlAnomalies: 24 },
  { time: "15:00", wazuh: 95, snort: 71, mlAnomalies: 19 },
  { time: "18:00", wazuh: 128, snort: 94, mlAnomalies: 31 },
  { time: "21:00", wazuh: 76, snort: 52, mlAnomalies: 14 },
];

export const SEVERITY_DISTRIBUTION = [
  { name: "Critical", value: 14, color: "#EF4444" },
  { name: "High", value: 46, color: "#F59E0B" },
  { name: "Medium", value: 118, color: "#6366F1" },
  { name: "Low", value: 230, color: "#00D9FF" },
  { name: "Info", value: 412, color: "#22C55E" },
];

export const INCIDENT_STATUS_DATA = [
  { status: "Open", count: 2, fill: "#EF4444" },
  { status: "Investigating", count: 3, fill: "#F59E0B" },
  { status: "Contained", count: 7, fill: "#00D9FF" },
  { status: "Resolved", count: 128, fill: "#22C55E" },
];

export const NETWORK_TRAFFIC_DATA = [
  { window: "10m", ingressMbps: 420, egressMbps: 260, blockedPps: 180 },
  { window: "20m", ingressMbps: 485, egressMbps: 290, blockedPps: 240 },
  { window: "30m", ingressMbps: 610, egressMbps: 340, blockedPps: 590 },
  { window: "40m", ingressMbps: 530, egressMbps: 310, blockedPps: 410 },
  { window: "50m", ingressMbps: 470, egressMbps: 275, blockedPps: 215 },
  { window: "60m", ingressMbps: 515, egressMbps: 298, blockedPps: 280 },
];

export const RECENT_SECURITY_EVENTS: SecurityEventRow[] = [
  {
    id: "EVT-9041",
    timestamp: "18:14:22 UTC",
    source: "Wazuh",
    host: "prod-auth-01",
    srcIp: "185.220.101.44",
    eventType: "Multiple SSH PAM authentication failures",
    mitreId: "T1110.001",
    severity: "critical",
    anomalyScore: 0.94,
    rawLog:
      '{"rule":{"id":"5712","level":10,"description":"SSHD brute force trying to get access"},"agent":{"name":"prod-auth-01"},"data":{"srcip":"185.220.101.44"}}',
  },
  {
    id: "EVT-9040",
    timestamp: "18:11:09 UTC",
    source: "ML Engine",
    host: "db-replica-03",
    srcIp: "10.24.8.119",
    eventType: "Anomalous outbound TLS byte spike (IsolationForest)",
    mitreId: "T1041",
    severity: "high",
    anomalyScore: 0.89,
    rawLog:
      '{"model":"iforest-net-v1","anomaly_score":0.89,"features":{"bytes_out":48291020,"baseline_z":4.7},"host":"db-replica-03"}',
  },
  {
    id: "EVT-9039",
    timestamp: "18:06:48 UTC",
    source: "Snort",
    host: "edge-fw-02",
    srcIp: "91.214.124.71",
    eventType: "ET EXPLOIT Possible SQL Injection Union Select",
    mitreId: "T1190",
    severity: "critical",
    anomalyScore: 0.92,
    rawLog:
      "[1:2019401:5] ET EXPLOIT SQL Injection Attempt [Classification: Web Application Attack] [Priority: 1] {TCP} 91.214.124.71:51244 -> 10.10.2.15:443",
  },
  {
    id: "EVT-9038",
    timestamp: "17:58:15 UTC",
    source: "OWASP ZAP",
    host: "portal-staging",
    srcIp: "10.10.4.22",
    eventType: "Missing Content-Security-Policy header on /api/auth",
    mitreId: "T1189",
    severity: "medium",
    anomalyScore: 0.48,
    rawLog:
      '{"pluginId":"10038","alert":"Content Security Policy (CSP) Header Not Set","risk":"Medium","url":"https://portal-staging.internal/api/auth"}',
  },
  {
    id: "EVT-9037",
    timestamp: "17:51:03 UTC",
    source: "Nmap",
    host: "dev-k8s-node-04",
    srcIp: "10.30.12.8",
    eventType: "Unexpected administrative port 2375 exposed on subnet",
    mitreId: "T1046",
    severity: "high",
    anomalyScore: 0.81,
    rawLog:
      "Host: 10.30.12.8 (dev-k8s-node-04) Ports: 22/open/tcp//ssh///, 2375/open/tcp//docker///",
  },
  {
    id: "EVT-9036",
    timestamp: "17:44:50 UTC",
    source: "Wazuh",
    host: "fin-ws-019",
    srcIp: "10.18.3.42",
    eventType: "Encoded PowerShell child process spawned by WinWord",
    mitreId: "T1059.001",
    severity: "critical",
    anomalyScore: 0.96,
    rawLog:
      '{"rule":{"id":"92032","description":"Suspicious PowerShell execution via Office parent"},"win":{"eventdata":{"parentImage":"WINWORD.EXE","commandLine":"powershell -enc ..."}}}',
  },
];

export const MONITORED_ENDPOINTS: EndpointItem[] = [
  {
    id: "AG-001",
    hostname: "prod-auth-01",
    ip: "10.10.1.14",
    os: "Ubuntu 24.04 LTS",
    agentVersion: "Wazuh 4.9.1",
    status: "warning",
    cpuPercent: 64,
    memoryPercent: 71,
    lastHeartbeat: "4s ago",
    openAlerts: 3,
  },
  {
    id: "AG-002",
    hostname: "db-replica-03",
    ip: "10.24.8.119",
    os: "Debian 12",
    agentVersion: "Wazuh 4.9.1",
    status: "healthy",
    cpuPercent: 42,
    memoryPercent: 68,
    lastHeartbeat: "2s ago",
    openAlerts: 1,
  },
  {
    id: "AG-003",
    hostname: "fin-ws-019",
    ip: "10.18.3.42",
    os: "Windows 11 Enterprise",
    agentVersion: "Wazuh 4.9.1",
    status: "isolated",
    cpuPercent: 81,
    memoryPercent: 76,
    lastHeartbeat: "11s ago",
    openAlerts: 4,
  },
  {
    id: "AG-004",
    hostname: "edge-fw-02",
    ip: "10.10.0.2",
    os: "Hardened Linux",
    agentVersion: "Snort 3.2 + Wazuh",
    status: "healthy",
    cpuPercent: 37,
    memoryPercent: 49,
    lastHeartbeat: "1s ago",
    openAlerts: 2,
  },
];

export const MITRE_TECHNIQUES: MitreTechniqueItem[] = [
  {
    id: "T1110",
    tactic: "Credential Access",
    technique: "Brute Force (SSH/RDP)",
    detections: 34,
    coverage: 92,
    severity: "critical",
  },
  {
    id: "T1059",
    tactic: "Execution",
    technique: "Command & Scripting Interpreter",
    detections: 19,
    coverage: 88,
    severity: "high",
  },
  {
    id: "T1190",
    tactic: "Initial Access",
    technique: "Exploit Public-Facing Application",
    detections: 12,
    coverage: 85,
    severity: "critical",
  },
  {
    id: "T1046",
    tactic: "Discovery",
    technique: "Network Service Discovery",
    detections: 27,
    coverage: 95,
    severity: "medium",
  },
  {
    id: "T1041",
    tactic: "Exfiltration",
    technique: "Exfiltration Over C2 Channel",
    detections: 5,
    coverage: 79,
    severity: "high",
  },
];

export const DEMO_INCIDENTS: IncidentItem[] = [
  {
    id: "INC-2026-041",
    title: "Macro-spawned PowerShell execution on fin-ws-019",
    severity: "critical",
    status: "investigating",
    assignee: "A. Sharma (IR Lead)",
    slaRemaining: "24m remaining",
    affectedAssets: 1,
    updatedAt: "6m ago",
  },
  {
    id: "INC-2026-040",
    title: "Distributed SSH brute-force campaign targeting prod-auth-01",
    severity: "critical",
    status: "contained",
    assignee: "M. Patel (SOC L2)",
    slaRemaining: "Contained",
    affectedAssets: 2,
    updatedAt: "18m ago",
  },
  {
    id: "INC-2026-039",
    title: "Unusual outbound TLS volume from db-replica-03",
    severity: "high",
    status: "open",
    assignee: "Unassigned",
    slaRemaining: "42m remaining",
    affectedAssets: 1,
    updatedAt: "29m ago",
  },
  {
    id: "INC-2026-038",
    title: "Exposed Docker TCP socket discovered via Nmap sweep",
    severity: "high",
    status: "investigating",
    assignee: "R. Chen (SecOps)",
    slaRemaining: "1h 15m remaining",
    affectedAssets: 1,
    updatedAt: "52m ago",
  },
  {
    id: "INC-2026-037",
    title: "SQLi probe burst blocked at edge-fw-02",
    severity: "medium",
    status: "resolved",
    assignee: "n8n SOAR Auto-Playbook",
    slaRemaining: "Met",
    affectedAssets: 1,
    updatedAt: "3h ago",
  },
];

export const DEMO_EVIDENCE: ForensicEvidenceItem[] = [
  {
    id: "EVD-401",
    incidentId: "INC-2026-041",
    name: "fin-ws-019_volatile_proc.dmp",
    type: "Memory Dump",
    sha256: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    size: "1.42 GB",
    collectedBy: "A. Sharma",
    collectedAt: "2026-12-10 17:52 UTC",
    verified: true,
  },
  {
    id: "EVD-402",
    incidentId: "INC-2026-040",
    name: "edge-fw-02_ssh_capture.pcap",
    type: "PCAP",
    sha256: "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
    size: "84.6 MB",
    collectedBy: "Snort Collector",
    collectedAt: "2026-12-10 17:38 UTC",
    verified: true,
  },
  {
    id: "EVD-403",
    incidentId: "INC-2026-038",
    name: "portal_zap_baseline_20261210.json",
    type: "ZAP Report",
    sha256: "4b227777d4dd1fc61c6f884f48641d02b4d121d3fd328cb08b5531fcacdabf8a",
    size: "2.1 MB",
    collectedBy: "OWASP ZAP Daemon",
    collectedAt: "2026-12-10 16:40 UTC",
    verified: true,
  },
];

export const DEMO_IOCS: ThreatIntelIoc[] = [
  {
    id: "IOC-01",
    indicator: "185.220.101.44",
    type: "IPv4",
    confidence: 96,
    malwareFamily: "SSH-Bruter / Botnet Exit",
    source: "AbuseIPDB + Snort",
    firstSeen: "2026-12-09",
  },
  {
    id: "IOC-02",
    indicator: "cdn-update-telemetry[.]xyz",
    type: "Domain",
    confidence: 91,
    malwareFamily: "AsyncRAT C2",
    source: "AlienVault OTX",
    firstSeen: "2026-12-10",
  },
  {
    id: "IOC-03",
    indicator: "91.214.124.71",
    type: "IPv4",
    confidence: 88,
    malwareFamily: "Automated SQLi Scanner",
    source: "Wazuh Threat Feed",
    firstSeen: "2026-12-08",
  },
];

export const DEMO_VULNERABILITIES: VulnerabilityItem[] = [
  {
    cve: "CVE-2025-24813",
    package: "apache-tomcat 10.1.30",
    asset: "portal-staging",
    cvss: 9.8,
    severity: "critical",
    status: "open",
  },
  {
    cve: "CVE-2025-19920",
    package: "openssl 3.0.13",
    asset: "prod-auth-01",
    cvss: 7.5,
    severity: "high",
    status: "patching",
  },
  {
    cve: "CVE-2024-45490",
    package: "libexpat 2.6.2",
    asset: "db-replica-03",
    cvss: 6.4,
    severity: "medium",
    status: "mitigated",
  },
];

export const DEMO_SCANS: ScanJobItem[] = [
  {
    id: "SCN-309",
    tool: "Nmap",
    target: "10.30.12.0/24",
    profile: "Service & Version Fingerprint (-sV -T4)",
    status: "completed",
    findings: 4,
    duration: "38s",
    startedAt: "17:50 UTC",
  },
  {
    id: "SCN-310",
    tool: "OWASP ZAP",
    target: "https://portal-staging.internal",
    profile: "Baseline DAST Spider + Passive Scan",
    status: "completed",
    findings: 6,
    duration: "2m 14s",
    startedAt: "16:38 UTC",
  },
  {
    id: "SCN-311",
    tool: "Nmap",
    target: "10.10.1.0/24",
    profile: "Zero-Trust Perimeter Audit",
    status: "scheduled",
    findings: 0,
    duration: "—",
    startedAt: "20:00 UTC",
  },
];

export const DEMO_PLAYBOOKS: PlaybookItem[] = [
  {
    id: "PB-01",
    name: "Auto-Block SSH Brute Force IP",
    trigger: "Wazuh Rule 5712 + ML Score >= 0.85",
    actions: [
      "Enrich IP (Threat Intel)",
      "Wazuh Active Response Drop",
      "Notify SOC Slack",
    ],
    status: "active",
    runs24h: 18,
    avgLatency: "1.4s",
  },
  {
    id: "PB-02",
    name: "Isolate Compromised Endpoint",
    trigger: "Incident Severity = Critical + PowerShell Dropper",
    actions: [
      "Quarantine Host via Wazuh",
      "Snapshot Volatile Logs",
      "Create Evidence Hash",
    ],
    status: "active",
    runs24h: 2,
    avgLatency: "3.1s",
  },
  {
    id: "PB-03",
    name: "OWASP ZAP Finding to Jira/Incident",
    trigger: "ZAP Scan Risk >= High",
    actions: ["Parse JSON Report", "Deduplicate CVE", "Assign SecOps Ticket"],
    status: "standby",
    runs24h: 0,
    avgLatency: "—",
  },
];

export const DEMO_USERS: RbacUserItem[] = [
  {
    id: "USR-01",
    name: "Aarav Sharma",
    email: "a.sharma@cybersentinel.demo",
    role: "Admin",
    mfaEnabled: true,
    lastActive: "Online now",
  },
  {
    id: "USR-02",
    name: "Meera Patel",
    email: "m.patel@cybersentinel.demo",
    role: "SOC Analyst",
    mfaEnabled: true,
    lastActive: "12m ago",
  },
  {
    id: "USR-03",
    name: "Ryan Chen",
    email: "r.chen@cybersentinel.demo",
    role: "Incident Responder",
    mfaEnabled: true,
    lastActive: "34m ago",
  },
  {
    id: "USR-04",
    name: "Elena Rostova",
    email: "e.rostova@cybersentinel.demo",
    role: "Viewer",
    mfaEnabled: false,
    lastActive: "2d ago",
  },
];

export const DEMO_AUDIT_LOGS: AuditLogItem[] = [
  {
    id: "AUD-712",
    timestamp: "18:15:02 UTC",
    actor: "a.sharma@cybersentinel.demo",
    action: "ENDPOINT_ISOLATE",
    resource: "fin-ws-019 (AG-003)",
    outcome: "allowed",
    ip: "10.0.5.12",
  },
  {
    id: "AUD-711",
    timestamp: "18:04:19 UTC",
    actor: "m.patel@cybersentinel.demo",
    action: "INCIDENT_ESCALATE",
    resource: "INC-2026-041",
    outcome: "allowed",
    ip: "10.0.5.44",
  },
  {
    id: "AUD-710",
    timestamp: "17:49:10 UTC",
    actor: "e.rostova@cybersentinel.demo",
    action: "NMAP_SCAN_START",
    resource: "10.10.1.0/24",
    outcome: "blocked",
    ip: "10.0.8.90",
  },
];
