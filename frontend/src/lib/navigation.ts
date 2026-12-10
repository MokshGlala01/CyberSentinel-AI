import {
  Activity,
  AlertTriangle,
  Bot,
  BrainCircuit,
  Cpu,
  FileBarChart2,
  FileSearch,
  FolderLock,
  Globe,
  HardDrive,
  History,
  LayoutDashboard,
  Network,
  Plug,
  Radar,
  ScanSearch,
  Settings,
  ShieldAlert,
  Users,
  Workflow,
  type LucideIcon,
} from "lucide-react";

export interface NavItem {
  title: string;
  href: string;
  icon: LucideIcon;
  badge?: string;
  group:
    | "Command & Telemetry"
    | "Response & Forensics"
    | "Assessment & AI"
    | "Operations & Governance";
  description: string;
}

export const DASHBOARD_NAV_ITEMS: NavItem[] = [
  {
    title: "SOC Overview",
    href: "/dashboard",
    icon: LayoutDashboard,
    group: "Command & Telemetry",
    description: "Unified executive posture, threat charts, and endpoint telemetry",
  },
  {
    title: "Security Events",
    href: "/dashboard/events",
    icon: Activity,
    badge: "Live Demo",
    group: "Command & Telemetry",
    description: "Normalized syslog, Wazuh, and Snort event stream",
  },
  {
    title: "Alerts Queue",
    href: "/dashboard/alerts",
    icon: AlertTriangle,
    badge: "14",
    group: "Command & Telemetry",
    description: "Prioritized threat alerts awaiting analyst triage",
  },
  {
    title: "Endpoints",
    href: "/dashboard/endpoints",
    icon: HardDrive,
    group: "Command & Telemetry",
    description: "Monitored hosts, agent health, and containment controls",
  },
  {
    title: "Network Telemetry",
    href: "/dashboard/network",
    icon: Network,
    group: "Command & Telemetry",
    description: "Snort NIDS packet flows, top talkers, and blocked traffic",
  },
  {
    title: "Incidents",
    href: "/dashboard/incidents",
    icon: ShieldAlert,
    badge: "5",
    group: "Response & Forensics",
    description: "Active incident response cases, SLAs, and assignment",
  },
  {
    title: "Digital Forensics",
    href: "/dashboard/forensics",
    icon: FileSearch,
    group: "Response & Forensics",
    description: "Process trees, timeline reconstruction, and memory triage",
  },
  {
    title: "Evidence Vault",
    href: "/dashboard/evidence",
    icon: FolderLock,
    group: "Response & Forensics",
    description: "SHA-256 verified artifacts and chain-of-custody records",
  },
  {
    title: "Threat Intelligence",
    href: "/dashboard/intelligence",
    icon: Globe,
    group: "Response & Forensics",
    description: "IOC feeds, threat actor profiles, and MITRE mapping",
  },
  {
    title: "Vulnerabilities",
    href: "/dashboard/vulnerabilities",
    icon: Radar,
    group: "Assessment & AI",
    description: "Prioritized CVEs, CVSS scores, and patch remediation",
  },
  {
    title: "Active Scans",
    href: "/dashboard/scans",
    icon: ScanSearch,
    group: "Assessment & AI",
    description: "Nmap discovery and OWASP ZAP DAST scan orchestrator",
  },
  {
    title: "AI Detection",
    href: "/dashboard/ai-detection",
    icon: BrainCircuit,
    group: "Assessment & AI",
    description: "Scikit-learn IsolationForest anomaly scores & drift",
  },
  {
    title: "AI Assistant",
    href: "/dashboard/ai-assistant",
    icon: Bot,
    group: "Assessment & AI",
    description: "Interactive CyberSentinel SOC investigation copilot",
  },
  {
    title: "SOAR Automation",
    href: "/dashboard/automation",
    icon: Workflow,
    group: "Operations & Governance",
    description: "n8n automated response playbooks and webhook runs",
  },
  {
    title: "Reports",
    href: "/dashboard/reports",
    icon: FileBarChart2,
    group: "Operations & Governance",
    description: "Executive posture summaries and compliance exports",
  },
  {
    title: "Integrations",
    href: "/dashboard/integrations",
    icon: Plug,
    group: "Operations & Governance",
    description: "Wazuh, Snort, Nmap, OWASP ZAP, n8n, and FastAPI status",
  },
  {
    title: "Users & RBAC",
    href: "/dashboard/users",
    icon: Users,
    group: "Operations & Governance",
    description: "Analyst accounts and Supabase role permissions",
  },
  {
    title: "Audit Logs",
    href: "/dashboard/audit-logs",
    icon: History,
    group: "Operations & Governance",
    description: "Immutable operator action log and compliance trail",
  },
  {
    title: "Settings",
    href: "/dashboard/settings",
    icon: Settings,
    group: "Operations & Governance",
    description: "Theme, alert thresholds, API endpoint, and notifications",
  },
];

export const NAV_GROUPS = [
  "Command & Telemetry",
  "Response & Forensics",
  "Assessment & AI",
  "Operations & Governance",
] as const;

export const PUBLIC_NAV_LINKS = [
  { label: "Platform", href: "/#features" },
  { label: "Architecture", href: "/#architecture" },
  { label: "About", href: "/about" },
  { label: "Live Demo", href: "/demo" },
  { label: "Contact", href: "/#contact" },
];

export const STACK_ICON_MAP = {
  Cpu,
};
