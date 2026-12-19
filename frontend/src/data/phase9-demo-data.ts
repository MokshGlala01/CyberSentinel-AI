import type {
  AssetRecord,
  CtiProviderResultRecord,
  MitreTechniqueRecord,
  ScanJobRecord,
  ThreatIndicatorRecord,
  VulnerabilityDetailRecord,
} from "@/lib/api";

export const DEMO_AUTHORIZED_ASSETS: AssetRecord[] = [
  {
    id: "demo-asset-1",
    organization_id: "demo-org",
    hostname: "lab-ubuntu-endpoint-01",
    ip_address: "192.168.56.10",
    os_family: "Ubuntu 24.04 LTS",
    asset_type: "server",
    criticality: "high",
    status: "active",
    ownership_confirmed: true,
    authorization_confirmed: true,
    authorized_at: "2026-12-18T07:30:00Z",
    target_url: null,
    authorization_notes:
      "Isolated VirtualBox host-only lab endpoint owned by SOC lab team.",
    created_at: "2026-12-18T07:25:00Z",
  },
  {
    id: "demo-asset-2",
    organization_id: "demo-org",
    hostname: "lab-web-dmz-01",
    ip_address: "192.168.56.25",
    os_family: "Ubuntu 22.04 LTS (Nginx)",
    asset_type: "web_app",
    criticality: "medium",
    status: "active",
    ownership_confirmed: true,
    authorization_confirmed: true,
    authorized_at: "2026-12-18T07:40:00Z",
    target_url: "https://192.168.56.25:8443",
    authorization_notes:
      "Approved for passive HTTP header checks, TLS inspection, and ZAP baseline import.",
    created_at: "2026-12-18T07:35:00Z",
  },
];

export const DEMO_CTI_IOCS: ThreatIndicatorRecord[] = [
  {
    id: "demo-ioc-1",
    organization_id: "demo-org",
    indicator_value: "198.51.100.44",
    indicator_type: "ipv4",
    category: "scanner_ip",
    confidence: 88,
    threat_actor: "Synthetic Recon Scanner",
    source: "virustotal,abuseipdb (Demo)",
    mitre_tactic: "Discovery",
    mitre_technique: "T1046",
    summary: "Reserved documentation IP simulating repeated SSH & port scan probes.",
    enrichment_data: {},
    is_active: true,
    is_synthetic: true,
    last_checked_at: "2026-12-18T08:15:00Z",
    first_seen_at: "2026-12-18T08:10:00Z",
    last_seen_at: "2026-12-18T08:15:00Z",
  },
  {
    id: "demo-ioc-2",
    organization_id: "demo-org",
    indicator_value: "c2-test.invalid",
    indicator_type: "domain",
    category: "c2_server",
    confidence: 92,
    threat_actor: "Simulated APT29 Beacon",
    source: "virustotal (Demo)",
    mitre_tactic: "Command and Control",
    mitre_technique: "T1071",
    summary: "Reserved .invalid domain representing simulated DNS beaconing telemetry.",
    enrichment_data: {},
    is_active: true,
    is_synthetic: true,
    last_checked_at: "2026-12-18T08:20:00Z",
    first_seen_at: "2026-12-18T08:00:00Z",
    last_seen_at: "2026-12-18T08:20:00Z",
  },
  {
    id: "demo-ioc-3",
    organization_id: "demo-org",
    indicator_value: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    indicator_type: "sha256",
    category: "malware_hash",
    confidence: 15,
    threat_actor: null,
    source: "virustotal (Demo)",
    mitre_tactic: "Execution",
    mitre_technique: "T1059",
    summary: "Benign SHA-256 baseline sample digest for offline verification.",
    enrichment_data: {},
    is_active: false,
    is_synthetic: true,
    last_checked_at: "2026-12-18T08:05:00Z",
    first_seen_at: "2026-12-18T08:05:00Z",
    last_seen_at: "2026-12-18T08:05:00Z",
  },
];

export const DEMO_CTI_HISTORY: CtiProviderResultRecord[] = [
  {
    id: "demo-hist-1",
    provider: "abuseipdb",
    indicator_value: "198.51.100.44",
    indicator_type: "ipv4",
    status: "hit",
    risk_score: 88,
    severity: "critical",
    source_attribution: "AbuseIPDB v2 API (Demo Preview)",
    mitre_tactic: "Discovery",
    mitre_technique: "T1046",
    summary:
      "Simulated AbuseIPDB score 88/100 across 24 demo reports (RFC 5737 test IP).",
    from_cache: true,
    cached_until: "2026-12-18T09:00:00Z",
    last_updated_at: "2026-12-18T08:15:00Z",
    raw_summary: { abuseConfidenceScore: 88, totalReports: 24 },
  },
  {
    id: "demo-hist-2",
    provider: "nvd",
    indicator_value: "CVE-2024-6387",
    indicator_type: "cve",
    status: "hit",
    risk_score: 81,
    severity: "high",
    source_attribution: "NIST NVD CVE API v2.0 (Demo Preview)",
    mitre_tactic: "Initial Access",
    mitre_technique: "T1190",
    summary:
      "CVE-2024-6387 (CVSS 8.1): OpenSSH Server regreSSHion signal handler race condition.",
    from_cache: true,
    cached_until: "2026-12-18T09:00:00Z",
    last_updated_at: "2026-12-18T08:12:00Z",
    raw_summary: { cve_id: "CVE-2024-6387", cvss_score: 8.1 },
  },
];

export const DEMO_MITRE_MATRIX: MitreTechniqueRecord[] = [
  {
    technique_id: "T1190",
    name: "Exploit Public-Facing Application",
    tactic: "Initial Access",
    severity: "critical",
    description:
      "Adversaries exploit weaknesses in exposed services such as web apps or OpenSSH.",
    mitigations:
      "Apply vendor patches promptly, restrict management ports, and enforce WAF rules.",
    observed_events_count: 3,
    linked_iocs_count: 1,
  },
  {
    technique_id: "T1110",
    name: "Brute Force",
    tactic: "Credential Access",
    severity: "high",
    description:
      "Repeated password guessing or credential stuffing against SSH or web login.",
    mitigations:
      "Enforce SSH key authentication, MFA, account lockouts, and SIEM correlation rules.",
    observed_events_count: 5,
    linked_iocs_count: 1,
  },
  {
    technique_id: "T1046",
    name: "Network Service Discovery",
    tactic: "Discovery",
    severity: "medium",
    description:
      "Scanning open TCP/UDP ports and enumerating service banners on lab subnets.",
    mitigations:
      "Monitor port sweeps via Snort NIDS rules and isolate VirtualBox host-only VLANs.",
    observed_events_count: 4,
    linked_iocs_count: 1,
  },
  {
    technique_id: "T1071",
    name: "Application Layer Protocol",
    tactic: "Command and Control",
    severity: "high",
    description: "Command-and-control beacons tunneled over HTTP/HTTPS or DNS queries.",
    mitigations:
      "Inspect egress traffic using Snort & UNSW-NB15 ML models; sinkhole malicious domains.",
    observed_events_count: 2,
    linked_iocs_count: 1,
  },
  {
    technique_id: "T1565.001",
    name: "Stored Data Manipulation",
    tactic: "Impact",
    severity: "high",
    description:
      "Unauthorized modification of critical system files such as /etc/passwd.",
    mitigations:
      "Continuously verify SHA-256 hashes and Wazuh syscheck File Integrity Monitoring.",
    observed_events_count: 1,
    linked_iocs_count: 0,
  },
  {
    technique_id: "T1566",
    name: "Phishing",
    tactic: "Initial Access",
    severity: "high",
    description: "Deceptive domain links attempting operator credential capture.",
    mitigations:
      "Enforce DMARC/DKIM and block verified malicious domains via VirusTotal enrichment.",
    observed_events_count: 0,
    linked_iocs_count: 0,
  },
];

export const DEMO_SCAN_JOBS: ScanJobRecord[] = [
  {
    id: "demo-scan-1",
    organization_id: "demo-org",
    asset_id: "demo-asset-2",
    hostname: "lab-web-dmz-01",
    tool: "header_inspect",
    target: "https://192.168.56.25:8443",
    profile: "safe_lab_check",
    status: "completed",
    authorization_status: "approved",
    findings_count: 3,
    findings_summary: {
      missing_headers: ["strict-transport-security", "content-security-policy"],
    },
    approval_notes: "Approved VirtualBox DMZ lab host inspection",
    is_synthetic: true,
    started_at: "2026-12-18T08:00:00Z",
    completed_at: "2026-12-18T08:00:02Z",
    created_at: "2026-12-18T07:59:00Z",
  },
  {
    id: "demo-scan-2",
    organization_id: "demo-org",
    asset_id: "demo-asset-1",
    hostname: "lab-ubuntu-endpoint-01",
    tool: "nmap",
    target: "192.168.56.20",
    profile: "nmap_xml_import",
    status: "completed",
    authorization_status: "approved",
    findings_count: 2,
    findings_summary: { open_ports: [22, 80] },
    approval_notes: "Imported offline VirtualBox lab Nmap XML report",
    is_synthetic: true,
    started_at: "2026-12-18T08:05:00Z",
    completed_at: "2026-12-18T08:05:01Z",
    created_at: "2026-12-18T08:05:00Z",
  },
];

export const DEMO_PHASE9_VULNS: VulnerabilityDetailRecord[] = [
  {
    id: "demo-vuln-1",
    organization_id: "demo-org",
    asset_id: "demo-asset-1",
    scan_job_id: null,
    hostname: "lab-ubuntu-endpoint-01",
    cve_id: "CVE-2024-6387",
    title: "OpenSSH Server regreSSHion Race Condition",
    description:
      "Detected vulnerable openssh-server package version via Wazuh inventory.",
    remediation:
      "Upgrade openssh-server to patched Ubuntu security release (>= 1:8.9p1-3ubuntu0.10).",
    port: 22,
    service_name: "ssh",
    package_name: "openssh-server",
    cvss_score: 8.1,
    severity: "high",
    status: "patching",
    discovered_by: "wazuh",
    is_synthetic: true,
    discovered_at: "2026-12-18T08:00:00Z",
    updated_at: "2026-12-18T08:10:00Z",
  },
  {
    id: "demo-vuln-2",
    organization_id: "demo-org",
    asset_id: "demo-asset-2",
    scan_job_id: "demo-scan-1",
    hostname: "lab-web-dmz-01",
    cve_id: "HDR-CSP-MISSING",
    title: "Missing Content-Security-Policy (CSP) Header",
    description: "Safe HTTP header check observed missing CSP response header.",
    remediation: "Define strict default-src 'self' CSP policy at Nginx reverse proxy.",
    port: 8443,
    service_name: "https",
    package_name: "nginx",
    cvss_score: 5.0,
    severity: "medium",
    status: "open",
    discovered_by: "header_inspect",
    is_synthetic: true,
    discovered_at: "2026-12-18T08:00:02Z",
    updated_at: "2026-12-18T08:00:02Z",
  },
  {
    id: "demo-vuln-3",
    organization_id: "demo-org",
    asset_id: "demo-asset-2",
    scan_job_id: null,
    hostname: "lab-web-dmz-01",
    cve_id: "ZAP-10038-CWE693",
    title: "HTTP Strict Transport Security (HSTS) Not Enforced",
    description: "Imported OWASP ZAP baseline alert flagged missing HSTS enforcement.",
    remediation: "Add Strict-Transport-Security: max-age=31536000; includeSubDomains.",
    port: 8443,
    service_name: "https",
    package_name: "CWE-693",
    cvss_score: 5.3,
    severity: "medium",
    status: "mitigated",
    discovered_by: "owasp_zap",
    is_synthetic: true,
    discovered_at: "2026-12-18T07:50:00Z",
    updated_at: "2026-12-18T08:20:00Z",
  },
];

export const SAMPLE_LAB_NMAP_XML = `<nmaprun scanner="nmap" args="nmap -sV 192.168.56.25">
  <host>
    <address addr="192.168.56.25" addrtype="ipv4"/>
    <ports>
      <port protocol="tcp" portid="22">
        <state state="open"/>
        <service name="ssh" product="OpenSSH" version="8.9p1 Ubuntu"/>
      </port>
      <port protocol="tcp" portid="8080">
        <state state="open"/>
        <service name="http" product="Werkzeug" version="3.0"/>
      </port>
    </ports>
  </host>
</nmaprun>`;

export const SAMPLE_LAB_ZAP_JSON = `{
  "site": [
    {
      "@name": "https://192.168.56.25:8443",
      "alerts": [
        {
          "pluginid": "10038",
          "name": "Content Security Policy (CSP) Header Not Set",
          "riskcode": "2",
          "cweid": "693",
          "desc": "Content Security Policy (CSP) adds an extra layer of protection against XSS.",
          "solution": "Ensure web server sets Content-Security-Policy header consistently."
        },
        {
          "pluginid": "10020",
          "name": "Missing Anti-clickjacking Header",
          "riskcode": "1",
          "cweid": "1021",
          "desc": "X-Frame-Options header is not included in the HTTP response.",
          "solution": "Configure X-Frame-Options DENY or CSP frame-ancestors 'none'."
        }
      ]
    }
  ]
}`;
