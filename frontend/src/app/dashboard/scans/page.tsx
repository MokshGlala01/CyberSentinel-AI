"use client";

import Link from "next/link";
import { useCallback, useEffect, useRef, useState, type ChangeEvent } from "react";
import {
  CheckCircle2,
  FileCode2,
  FlaskConical,
  Lock,
  Play,
  RefreshCw,
  ScanSearch,
  ShieldCheck,
  Upload,
  XCircle,
} from "lucide-react";
import { toast } from "sonner";

import { useAuth } from "@/components/auth/auth-context";
import { SeverityBadge } from "@/components/dashboard/severity-badge";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import {
  DEMO_AUTHORIZED_ASSETS,
  DEMO_SCAN_JOBS,
  SAMPLE_LAB_NMAP_XML,
  SAMPLE_LAB_ZAP_JSON,
} from "@/data/phase9-demo-data";
import {
  approveScanApi,
  authorizeAssetApi,
  executeSafeScanApi,
  fetchAssetsApi,
  fetchScanJobsApi,
  importNmapXmlApi,
  importZapJsonApi,
  requestScanApi,
  type AssetRecord,
  type ScanJobRecord,
  type VulnerabilityDetailRecord,
} from "@/lib/api";

function parseNmapXmlClient(
  rawXml: string,
  targetLabel: string
): { findings: VulnerabilityDetailRecord[]; error?: string } {
  const upper = rawXml.toUpperCase();
  if (upper.includes("<!DOCTYPE") || upper.includes("<!ENTITY")) {
    return {
      findings: [],
      error: "XML external entities (DOCTYPE/ENTITY) are forbidden in Nmap imports.",
    };
  }
  const parser = new DOMParser();
  const doc = parser.parseFromString(rawXml, "text/xml");
  if (doc.querySelector("parsererror")) {
    return { findings: [], error: "Malformed Nmap XML report." };
  }
  const root = doc.documentElement;
  if (!root || root.tagName !== "nmaprun") {
    return {
      findings: [],
      error: "Invalid Nmap XML root element: expected <nmaprun>.",
    };
  }

  const nowIso = new Date().toISOString();
  const findings: VulnerabilityDetailRecord[] = [];
  const hosts = Array.from(root.querySelectorAll("host"));
  hosts.forEach((hostEl) => {
    const hostIp =
      hostEl.querySelector("address")?.getAttribute("addr") || targetLabel || "lab-host";
    const ports = Array.from(hostEl.querySelectorAll("ports > port"));
    ports.forEach((portEl) => {
      const state = portEl.querySelector("state")?.getAttribute("state");
      if (state && state !== "open") return;
      const portNum = Number.parseInt(portEl.getAttribute("portid") || "0", 10);
      const proto = portEl.getAttribute("protocol") || "tcp";
      const svcEl = portEl.querySelector("service");
      const svcName = svcEl?.getAttribute("name") || "unknown";
      const product = svcEl?.getAttribute("product") || "";
      const version = svcEl?.getAttribute("version") || "";
      const pkgLabel = `${svcName} ${product} ${version}`.trim();

      const sev: VulnerabilityDetailRecord["severity"] = [
        21, 23, 445, 3389, 5900,
      ].includes(portNum)
        ? "high"
        : [22, 80, 443, 8080, 5432].includes(portNum)
          ? "medium"
          : "low";

      findings.push({
        id: `demo-nmap-${Date.now()}-${findings.length + 1}`,
        organization_id: "demo-org",
        asset_id: null,
        scan_job_id: null,
        hostname: hostIp,
        cve_id: `NMAP-${proto.toUpperCase()}-${portNum}`,
        title: `Exposed Service Port ${portNum}/${proto} (${svcName})`,
        description: `Nmap discovered open ${portNum}/${proto} on ${hostIp} running ${pkgLabel || "unknown service"}.`,
        remediation: `Verify need for open port ${portNum}/${proto} (${svcName}); restrict access to authorized lab/management subnets via firewall.`,
        port: portNum,
        service_name: svcName,
        package_name: pkgLabel || null,
        cvss_score: sev === "high" ? 7.5 : sev === "medium" ? 5.0 : 2.5,
        severity: sev,
        status: "open",
        discovered_by: "nmap",
        is_synthetic: true,
        discovered_at: nowIso,
        updated_at: nowIso,
      });
    });
  });

  return { findings };
}

function parseZapJsonClient(rawJson: string): {
  findings: VulnerabilityDetailRecord[];
  target: string;
  error?: string;
} {
  const trimmed = rawJson.trim();
  if (!trimmed.startsWith("{")) {
    return {
      findings: [],
      target: "zap-target",
      error: "Invalid OWASP ZAP report: expected JSON with a 'site' alerts array.",
    };
  }
  let doc: { site?: Array<Record<string, unknown>> };
  try {
    doc = JSON.parse(trimmed) as { site?: Array<Record<string, unknown>> };
  } catch {
    return { findings: [], target: "zap-target", error: "Malformed OWASP ZAP JSON." };
  }
  if (!Array.isArray(doc.site) || doc.site.length === 0) {
    return {
      findings: [],
      target: "zap-target",
      error: "Invalid OWASP ZAP JSON: missing non-empty 'site' array.",
    };
  }

  const riskMap: Record<string, VulnerabilityDetailRecord["severity"]> = {
    "0": "info",
    "1": "low",
    "2": "medium",
    "3": "high",
    "4": "critical",
  };
  const cvssMap: Record<string, number> = {
    info: 0.0,
    low: 3.1,
    medium: 5.8,
    high: 7.8,
    critical: 9.3,
  };

  const nowIso = new Date().toISOString();
  const target = String(doc.site[0]?.["@name"] || "zap-target");
  const findings: VulnerabilityDetailRecord[] = [];

  doc.site.forEach((site) => {
    const siteName = String(site?.["@name"] || target);
    const alerts = Array.isArray(site?.alerts) ? site.alerts : [];
    alerts.forEach((rawAlert) => {
      const alert = rawAlert as Record<string, unknown>;
      const pluginId = String(alert.pluginid || alert.alertRef || findings.length + 1);
      const name = String(alert.name || alert.alert || "OWASP ZAP Finding");
      const riskCode = String(alert.riskcode ?? "");
      const sev = riskMap[riskCode] || "medium";
      const desc = String(alert.desc || name);
      const sol = String(
        alert.solution || "Apply OWASP ASVS input/output security controls."
      );
      const cwe = alert.cweid ? String(alert.cweid) : "";

      findings.push({
        id: `demo-zap-${Date.now()}-${findings.length + 1}`,
        organization_id: "demo-org",
        asset_id: null,
        scan_job_id: null,
        hostname: siteName,
        cve_id: cwe ? `ZAP-${pluginId}-CWE${cwe}` : `ZAP-${pluginId}`,
        title: name,
        description: desc.slice(0, 2000),
        remediation: sol.slice(0, 2000),
        port: null,
        service_name: "http",
        package_name: cwe ? `CWE-${cwe}` : "web-app",
        cvss_score: cvssMap[sev] ?? 5.0,
        severity: sev,
        status: "open",
        discovered_by: "owasp_zap",
        is_synthetic: true,
        discovered_at: nowIso,
        updated_at: nowIso,
      });
    });
  });

  return { findings, target };
}

export default function ScansPage() {
  const { accessToken, activeOrgId, activeRole, isDemoMode } = useAuth();
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const [assets, setAssets] = useState<AssetRecord[]>(DEMO_AUTHORIZED_ASSETS);
  const [selectedAssetId, setSelectedAssetId] = useState<string>(
    DEMO_AUTHORIZED_ASSETS[0]?.id ?? ""
  );
  const [tool, setTool] = useState<"header_inspect" | "tls_inspect">("header_inspect");
  const [scans, setScans] = useState<ScanJobRecord[]>(DEMO_SCAN_JOBS);
  const [reportFormat, setReportFormat] = useState<"nmap" | "zap">("nmap");
  const [reportContent, setReportContent] = useState(SAMPLE_LAB_NMAP_XML);
  const [uploadedFileName, setUploadedFileName] = useState<string | null>(null);
  const [extractedFindings, setExtractedFindings] = useState<VulnerabilityDetailRecord[]>(
    []
  );
  const [busy, setBusy] = useState<string | null>(null);

  const isAdmin = isDemoMode || activeRole === "administrator";
  const canWrite =
    isDemoMode || activeRole === "administrator" || activeRole === "soc_analyst";

  const loadAll = useCallback(async () => {
    if (isDemoMode || !accessToken || !activeOrgId) {
      setAssets(DEMO_AUTHORIZED_ASSETS);
      setScans(DEMO_SCAN_JOBS);
      return;
    }
    const [assetsRes, scansRes] = await Promise.all([
      fetchAssetsApi(accessToken, activeOrgId),
      fetchScanJobsApi(accessToken, activeOrgId, "live"),
    ]);
    if (assetsRes.ok && assetsRes.data) {
      setAssets(assetsRes.data);
      if (assetsRes.data.length > 0) {
        setSelectedAssetId((prev) =>
          assetsRes.data!.some((a) => a.id === prev) ? prev : assetsRes.data![0].id
        );
      }
    }
    if (scansRes.ok && scansRes.data) setScans(scansRes.data);
  }, [accessToken, activeOrgId, isDemoMode]);

  useEffect(() => {
    const id = requestAnimationFrame(() => {
      void loadAll();
    });
    return () => cancelAnimationFrame(id);
  }, [loadAll]);

  const selectedAsset = assets.find((a) => a.id === selectedAssetId) ?? null;

  const handleFileUpload = async (e: ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    if (file.size > 5 * 1024 * 1024) {
      toast.error("Report file exceeds 5 MB limit.");
      return;
    }
    const text = await file.text();
    const lowerName = file.name.toLowerCase();
    const trimmed = text.trim();
    if (lowerName.endsWith(".json") || trimmed.startsWith("{")) {
      setReportFormat("zap");
    } else if (lowerName.endsWith(".xml") || trimmed.startsWith("<")) {
      setReportFormat("nmap");
    }
    setReportContent(text);
    setUploadedFileName(file.name);
    toast.success(`Loaded '${file.name}'. Review and click Import Report.`);
    e.target.value = "";
  };

  const handleAuthorizeSelectedAsset = async () => {
    if (!selectedAsset) return;
    if (isDemoMode || !accessToken) {
      toast.success("Asset authorization confirmed (Demo Mode).");
      return;
    }
    setBusy("auth-asset");
    const res = await authorizeAssetApi(
      accessToken,
      selectedAsset.id,
      {
        ownership_confirmed: true,
        authorization_confirmed: true,
        target_url: selectedAsset.target_url ?? `http://${selectedAsset.ip_address}`,
        authorization_notes: "Confirmed authorized lab asset via Console.",
      },
      activeOrgId
    );
    setBusy(null);
    if (!res.ok) {
      toast.error(res.error ?? "Asset authorization failed");
      return;
    }
    toast.success(`Authorized '${selectedAsset.hostname}' for safe checks.`);
    await loadAll();
  };

  const handleRequestScan = async () => {
    if (isDemoMode || !accessToken) {
      const demoJob: ScanJobRecord = {
        id: `demo-scan-${scans.length + 1}`,
        organization_id: "demo-org",
        asset_id: selectedAsset?.id ?? "demo-asset-2",
        hostname: selectedAsset?.hostname ?? "lab-web-dmz-01",
        tool,
        target: selectedAsset?.target_url ?? selectedAsset?.ip_address ?? "192.168.56.25",
        profile: "safe_lab_check",
        status: "queued",
        authorization_status: "pending_approval",
        findings_count: 0,
        findings_summary: {},
        approval_notes: "Queued in Demo Mode",
        is_synthetic: true,
        started_at: null,
        completed_at: null,
        created_at: new Date().toISOString(),
      };
      setScans((prev) => [demoJob, ...prev]);
      toast.success(`Requested ${tool} approval in Demo Mode.`);
      return;
    }
    if (!selectedAssetId) {
      toast.error("Register and select an authorized lab asset first.");
      return;
    }
    setBusy("req-scan");
    const res = await requestScanApi(
      accessToken,
      { asset_id: selectedAssetId, tool, profile: "safe_lab_check" },
      activeOrgId
    );
    setBusy(null);
    if (!res.ok) {
      toast.error(res.error ?? "Scan request rejected");
      return;
    }
    toast.success("Requested scan job (awaiting Administrator approval).");
    await loadAll();
  };

  const handleDecision = async (scanId: string, decision: "approved" | "rejected") => {
    if (isDemoMode || !accessToken) {
      setScans((prev) =>
        prev.map((j) => (j.id === scanId ? { ...j, authorization_status: decision } : j))
      );
      toast.success(`Marked scan ${decision} (Demo Mode).`);
      return;
    }
    const res = await approveScanApi(
      accessToken,
      scanId,
      decision,
      `Decision via Console (${decision})`,
      activeOrgId
    );
    if (!res.ok) {
      toast.error(res.error ?? "Approval failed");
      return;
    }
    toast.success(`Scan job ${decision}.`);
    await loadAll();
  };

  const handleExecuteSafeCheck = async (scanId: string) => {
    if (isDemoMode || !accessToken) {
      toast.success("Executed safe header/TLS check preview (Demo Mode).");
      return;
    }
    setBusy(`exec-${scanId}`);
    const res = await executeSafeScanApi(accessToken, scanId, activeOrgId);
    setBusy(null);
    if (!res.ok || !res.data) {
      toast.error(res.error ?? "Safe check execution failed");
      return;
    }
    toast.success(
      `Check completed (${res.data.status}) with ${res.data.findings_count} findings.`
    );
    await loadAll();
  };

  const handleImportReport = async () => {
    if (!reportContent.trim()) {
      toast.error("Provide Nmap XML or OWASP ZAP JSON report content or upload a file.");
      return;
    }

    if (isDemoMode || !accessToken) {
      const targetLabel = selectedAsset?.hostname ?? "lab-import-host";
      if (reportFormat === "nmap") {
        const parsed = parseNmapXmlClient(reportContent, targetLabel);
        if (parsed.error) {
          toast.error(parsed.error);
          return;
        }
        setExtractedFindings(parsed.findings);
        setScans((prev) => [
          {
            id: `demo-import-${Date.now()}`,
            organization_id: "demo-org",
            asset_id: selectedAsset?.id ?? null,
            hostname: targetLabel,
            tool: "nmap",
            target: uploadedFileName ?? targetLabel,
            profile: "nmap_xml_import",
            status: "completed",
            authorization_status: "approved",
            findings_count: parsed.findings.length,
            findings_summary: {},
            approval_notes: "Offline Nmap XML report parsed (Demo Mode)",
            is_synthetic: true,
            started_at: new Date().toISOString(),
            completed_at: new Date().toISOString(),
            created_at: new Date().toISOString(),
          },
          ...prev,
        ]);
        toast.success(
          `Extracted ${parsed.findings.length} service findings from Nmap XML (Demo Mode).`
        );
      } else {
        const parsed = parseZapJsonClient(reportContent);
        if (parsed.error) {
          toast.error(parsed.error);
          return;
        }
        setExtractedFindings(parsed.findings);
        setScans((prev) => [
          {
            id: `demo-import-${Date.now()}`,
            organization_id: "demo-org",
            asset_id: selectedAsset?.id ?? null,
            hostname: selectedAsset?.hostname ?? parsed.target,
            tool: "owasp_zap",
            target: uploadedFileName ?? parsed.target,
            profile: "zap_json_import",
            status: "completed",
            authorization_status: "approved",
            findings_count: parsed.findings.length,
            findings_summary: {},
            approval_notes: "Offline OWASP ZAP JSON parsed (Demo Mode)",
            is_synthetic: true,
            started_at: new Date().toISOString(),
            completed_at: new Date().toISOString(),
            created_at: new Date().toISOString(),
          },
          ...prev,
        ]);
        toast.success(
          `Extracted ${parsed.findings.length} vulnerability findings from OWASP ZAP JSON (Demo Mode).`
        );
      }
      return;
    }

    setBusy("import");
    const res =
      reportFormat === "nmap"
        ? await importNmapXmlApi(
            accessToken,
            { asset_id: selectedAssetId || null, raw_content: reportContent },
            activeOrgId
          )
        : await importZapJsonApi(
            accessToken,
            { asset_id: selectedAssetId || null, raw_content: reportContent },
            activeOrgId
          );
    setBusy(null);
    if (!res.ok || !res.data) {
      toast.error(res.error ?? "Report import failed");
      return;
    }
    setExtractedFindings(res.data.findings ?? []);
    toast.success(
      `Imported ${res.data.findings_imported} findings from ${reportFormat.toUpperCase()} report.`
    );
    await loadAll();
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="font-heading text-xl font-bold">
            Authorized Vulnerability Assessment &amp; Scan History
          </h2>
          <p className="text-muted-foreground text-xs">
            Offline Nmap XML &amp; OWASP ZAP report import paired with approval-gated
            read-only HTTP header and TLS checks on allowlisted lab assets.
          </p>
        </div>
        <div className="flex items-center gap-2">
          {(isDemoMode || !accessToken) && (
            <Badge variant="warning" className="gap-1 font-mono text-[10px]">
              <FlaskConical className="size-3" />
              DEMO ASSESSMENT
            </Badge>
          )}
          <Button size="xs" variant="outline" onClick={() => void loadAll()}>
            <RefreshCw className="size-3" />
            Refresh
          </Button>
        </div>
      </div>

      {/* Security Guardrail Banner */}
      <div className="glass-panel flex items-start gap-2.5 rounded-xl border border-emerald-500/25 bg-emerald-500/5 p-3 text-xs">
        <Lock className="mt-0.5 size-4 shrink-0 text-emerald-400" />
        <p className="text-muted-foreground">
          <strong>Strict Assessment Boundary:</strong> Checks require confirmed asset
          ownership, Administrator scan approval, and server-side private/lab allowlists.
          Public targets, arbitrary URLs, shell execution, and exploit attacks are
          permanently disabled.
        </p>
      </div>

      <div className="grid gap-4 lg:grid-cols-12">
        {/* Safe Approved Check Request */}
        <Card className="glass-panel lg:col-span-5">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <ScanSearch className="size-4 text-[#00D9FF]" />
              Safe Approved Lab Checks
            </CardTitle>
            <CardDescription className="text-xs">
              Select an authorized asset, request a header/TLS check, then approve and
              execute.
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-3">
            {assets.length > 0 && (
              <div className="space-y-1.5">
                <label className="text-muted-foreground font-mono text-[10px] uppercase">
                  Registered Asset
                </label>
                <select
                  aria-label="Target authorized asset"
                  value={selectedAssetId}
                  onChange={(e) => setSelectedAssetId(e.target.value)}
                  className="bg-background w-full rounded border border-white/10 px-2.5 py-1.5 font-mono text-xs"
                >
                  {assets.map((a) => (
                    <option key={a.id} value={a.id}>
                      {a.hostname} ({a.ip_address}){" "}
                      {a.authorization_confirmed ? "✓ Authorized" : "• Unconfirmed"}
                    </option>
                  ))}
                </select>
                {selectedAsset && !selectedAsset.authorization_confirmed && isAdmin && (
                  <Button
                    size="xs"
                    variant="outline"
                    disabled={busy === "auth-asset"}
                    onClick={() => void handleAuthorizeSelectedAsset()}
                  >
                    <ShieldCheck className="size-3" />
                    Confirm Ownership &amp; Authorize Asset
                  </Button>
                )}
              </div>
            )}

            <div className="space-y-1.5">
              <label className="text-muted-foreground font-mono text-[10px] uppercase">
                Safe Read-Only Inspection Tool
              </label>
              <select
                aria-label="Safe check tool"
                value={tool}
                onChange={(e) =>
                  setTool(e.target.value as "header_inspect" | "tls_inspect")
                }
                className="bg-background w-full rounded border border-white/10 px-2.5 py-1.5 font-mono text-xs"
              >
                <option value="header_inspect">
                  HTTP Security Header Inspection (HSTS, CSP, XFO)
                </option>
                <option value="tls_inspect">
                  TLS Protocol &amp; Certificate Inspection
                </option>
              </select>
            </div>

            {canWrite && (
              <Button
                size="sm"
                className="w-full"
                disabled={busy === "req-scan"}
                onClick={() => void handleRequestScan()}
              >
                <Play className="size-3.5" />
                Request Safe Lab Check (Requires Approval)
              </Button>
            )}
          </CardContent>
        </Card>

        {/* Nmap XML / OWASP ZAP Report Import */}
        <Card className="glass-panel lg:col-span-7">
          <CardHeader>
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div>
                <CardTitle className="flex items-center gap-2 text-base">
                  <Upload className="size-4 text-[#00D9FF]" />
                  Import Nmap XML / OWASP ZAP Report
                </CardTitle>
                <CardDescription className="text-xs">
                  Upload a `.xml`/`.json` file or paste output to extract services,
                  descriptions, severities, and remediations.
                </CardDescription>
              </div>
              <div className="flex gap-1.5">
                <Button
                  size="xs"
                  variant={reportFormat === "nmap" ? "default" : "outline"}
                  onClick={() => {
                    setReportFormat("nmap");
                    setUploadedFileName(null);
                    setReportContent(SAMPLE_LAB_NMAP_XML);
                  }}
                >
                  Nmap XML
                </Button>
                <Button
                  size="xs"
                  variant={reportFormat === "zap" ? "default" : "outline"}
                  onClick={() => {
                    setReportFormat("zap");
                    setUploadedFileName(null);
                    setReportContent(SAMPLE_LAB_ZAP_JSON);
                  }}
                >
                  OWASP ZAP JSON
                </Button>
              </div>
            </div>
          </CardHeader>
          <CardContent className="space-y-3">
            <div className="flex flex-wrap items-center gap-2">
              <input
                ref={fileInputRef}
                type="file"
                accept=".xml,.json,.txt"
                onChange={(e) => void handleFileUpload(e)}
                className="hidden"
                aria-label="Upload Nmap XML or OWASP ZAP JSON report file"
              />
              <Button
                size="xs"
                variant="outline"
                type="button"
                onClick={() => fileInputRef.current?.click()}
              >
                <FileCode2 className="size-3.5" />
                Upload .xml / .json File
              </Button>
              {uploadedFileName && (
                <Badge variant="outline" className="font-mono text-[10px]">
                  Loaded: {uploadedFileName}
                </Badge>
              )}
            </div>
            <textarea
              value={reportContent}
              onChange={(e) => {
                setReportContent(e.target.value);
                setUploadedFileName(null);
              }}
              rows={6}
              placeholder="Paste Nmap -oX XML or OWASP ZAP JSON output..."
              className="bg-background/60 w-full rounded-md border border-white/10 px-3 py-2 font-mono text-[11px] focus:ring-1 focus:ring-[#00D9FF] focus:outline-none"
            />
            {canWrite && (
              <div className="flex flex-wrap items-center gap-2">
                <Button
                  size="sm"
                  disabled={busy === "import"}
                  onClick={() => void handleImportReport()}
                >
                  <Upload className="size-3.5" />
                  {busy === "import"
                    ? "Importing..."
                    : `Import ${reportFormat.toUpperCase()} Report`}
                </Button>
                <Button asChild size="sm" variant="outline">
                  <Link href="/dashboard/vulnerabilities">View Vulnerabilities</Link>
                </Button>
              </div>
            )}
          </CardContent>
        </Card>
      </div>

      {/* Extracted Findings Preview */}
      {extractedFindings.length > 0 && (
        <Card className="glass-panel border-[#00D9FF]/30">
          <CardHeader className="flex flex-wrap items-center justify-between gap-2 sm:flex-row">
            <div>
              <CardTitle className="flex items-center gap-2 text-base">
                <CheckCircle2 className="size-4 text-emerald-400" />
                Extracted Report Findings ({extractedFindings.length})
              </CardTitle>
              <CardDescription className="text-xs">
                Services, descriptions, severity classifications, and remediation
                recommendations parsed from the imported report.
              </CardDescription>
            </div>
            <Button asChild size="xs" variant="outline">
              <Link href="/dashboard/vulnerabilities">Open Full Remediation View</Link>
            </Button>
          </CardHeader>
          <CardContent className="overflow-x-auto">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Ref / CVE</TableHead>
                  <TableHead>Service / Port</TableHead>
                  <TableHead>Vulnerability Description</TableHead>
                  <TableHead>Severity</TableHead>
                  <TableHead>Remediation Recommendation</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {extractedFindings.map((f) => (
                  <TableRow key={f.id}>
                    <TableCell className="font-mono text-xs font-semibold">
                      <div>{f.cve_id}</div>
                      {f.cvss_score != null && (
                        <div className="text-muted-foreground text-[10px]">
                          CVSS {f.cvss_score.toFixed(1)}
                        </div>
                      )}
                    </TableCell>
                    <TableCell className="font-mono text-xs">
                      <div>{f.hostname ?? "—"}</div>
                      <div className="text-muted-foreground text-[10px]">
                        {f.package_name ?? f.service_name ?? "—"}
                        {f.port ? ` :${f.port}` : ""}
                      </div>
                    </TableCell>
                    <TableCell className="max-w-xs text-xs">
                      <div className="font-medium">{f.title}</div>
                      <div className="text-muted-foreground mt-0.5 text-[11px]">
                        {f.description}
                      </div>
                    </TableCell>
                    <TableCell>
                      <SeverityBadge severity={f.severity} />
                    </TableCell>
                    <TableCell className="text-muted-foreground max-w-xs text-xs">
                      {f.remediation ?? "Review vendor security advisory."}
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </CardContent>
        </Card>
      )}

      {/* Scan History & Approval Queue */}
      <Card className="glass-panel">
        <CardHeader>
          <CardTitle className="text-base">Scan History &amp; Approval Queue</CardTitle>
        </CardHeader>
        <CardContent className="overflow-x-auto">
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Tool / Profile</TableHead>
                <TableHead>Target Asset</TableHead>
                <TableHead>Authorization</TableHead>
                <TableHead>Status</TableHead>
                <TableHead>Findings</TableHead>
                <TableHead>Actions</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {scans.length === 0 ? (
                <TableRow>
                  <TableCell
                    colSpan={6}
                    className="text-muted-foreground py-6 text-center text-xs"
                  >
                    No assessment jobs or imported reports recorded yet.
                  </TableCell>
                </TableRow>
              ) : (
                scans.map((job) => (
                  <TableRow key={job.id}>
                    <TableCell className="font-mono text-xs">
                      <div className="font-semibold uppercase">{job.tool}</div>
                      <div className="text-muted-foreground text-[10px]">
                        {job.profile}
                      </div>
                    </TableCell>
                    <TableCell className="font-mono text-xs">
                      <div>{job.hostname ?? job.target}</div>
                      <div className="text-muted-foreground text-[10px]">
                        {job.target}
                      </div>
                    </TableCell>
                    <TableCell>
                      <Badge
                        variant={
                          job.authorization_status === "approved"
                            ? "success"
                            : job.authorization_status === "rejected"
                              ? "destructive"
                              : "warning"
                        }
                        className="font-mono text-[10px] uppercase"
                      >
                        {job.authorization_status}
                      </Badge>
                    </TableCell>
                    <TableCell>
                      <Badge
                        variant="outline"
                        className="font-mono text-[10px] uppercase"
                      >
                        {job.status}
                      </Badge>
                    </TableCell>
                    <TableCell className="font-mono text-xs">
                      {job.findings_count}
                    </TableCell>
                    <TableCell>
                      <div className="flex flex-wrap gap-1.5">
                        {isAdmin && job.authorization_status === "pending_approval" && (
                          <>
                            <Button
                              size="xs"
                              onClick={() => void handleDecision(job.id, "approved")}
                            >
                              <CheckCircle2 className="size-3" />
                              Approve
                            </Button>
                            <Button
                              size="xs"
                              variant="destructive"
                              onClick={() => void handleDecision(job.id, "rejected")}
                            >
                              <XCircle className="size-3" />
                              Reject
                            </Button>
                          </>
                        )}
                        {canWrite &&
                          job.authorization_status === "approved" &&
                          job.status === "queued" &&
                          (job.tool === "header_inspect" ||
                            job.tool === "tls_inspect") && (
                            <Button
                              size="xs"
                              disabled={busy === `exec-${job.id}`}
                              onClick={() => void handleExecuteSafeCheck(job.id)}
                            >
                              <Play className="size-3" />
                              Execute Safe Check
                            </Button>
                          )}
                      </div>
                    </TableCell>
                  </TableRow>
                ))
              )}
            </TableBody>
          </Table>
        </CardContent>
      </Card>
    </div>
  );
}
