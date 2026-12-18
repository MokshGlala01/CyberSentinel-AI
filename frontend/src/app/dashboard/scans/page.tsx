"use client";

import { useCallback, useEffect, useState } from "react";
import {
  CheckCircle2,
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
} from "@/lib/api";

export default function ScansPage() {
  const { accessToken, activeOrgId, activeRole, isDemoMode } = useAuth();
  const [assets, setAssets] = useState<AssetRecord[]>([]);
  const [selectedAssetId, setSelectedAssetId] = useState<string>("");
  const [tool, setTool] = useState<"header_inspect" | "tls_inspect">("header_inspect");
  const [scans, setScans] = useState<ScanJobRecord[]>(DEMO_SCAN_JOBS);
  const [reportFormat, setReportFormat] = useState<"nmap" | "zap">("nmap");
  const [reportContent, setReportContent] = useState(SAMPLE_LAB_NMAP_XML);
  const [busy, setBusy] = useState<string | null>(null);

  const isAdmin = isDemoMode || activeRole === "administrator";
  const canWrite =
    isDemoMode || activeRole === "administrator" || activeRole === "soc_analyst";

  const loadAll = useCallback(async () => {
    if (isDemoMode || !accessToken || !activeOrgId) {
      setScans(DEMO_SCAN_JOBS);
      return;
    }
    const [assetsRes, scansRes] = await Promise.all([
      fetchAssetsApi(accessToken, activeOrgId),
      fetchScanJobsApi(accessToken, activeOrgId, "live"),
    ]);
    if (assetsRes.ok && assetsRes.data) {
      setAssets(assetsRes.data);
      if (!selectedAssetId && assetsRes.data.length > 0) {
        setSelectedAssetId(assetsRes.data[0].id);
      }
    }
    if (scansRes.ok && scansRes.data) setScans(scansRes.data);
  }, [accessToken, activeOrgId, isDemoMode, selectedAssetId]);

  useEffect(() => {
    const id = requestAnimationFrame(() => {
      void loadAll();
    });
    return () => cancelAnimationFrame(id);
  }, [loadAll]);

  const selectedAsset = assets.find((a) => a.id === selectedAssetId) ?? null;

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
        asset_id: "demo-asset-2",
        hostname: "lab-web-dmz-01",
        tool,
        target: "https://192.168.56.25:8443",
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
      toast.error("Provide Nmap XML or OWASP ZAP JSON report content.");
      return;
    }
    if (isDemoMode || !accessToken) {
      toast.success(
        `Imported ${reportFormat.toUpperCase()} sample report preview (Demo Mode).`
      );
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
                  XXE-safe parser normalizing offline VirtualBox lab scan reports.
                </CardDescription>
              </div>
              <div className="flex gap-1.5">
                <Button
                  size="xs"
                  variant={reportFormat === "nmap" ? "default" : "outline"}
                  onClick={() => {
                    setReportFormat("nmap");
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
                    setReportContent(SAMPLE_LAB_ZAP_JSON);
                  }}
                >
                  OWASP ZAP JSON
                </Button>
              </div>
            </div>
          </CardHeader>
          <CardContent className="space-y-3">
            <textarea
              value={reportContent}
              onChange={(e) => setReportContent(e.target.value)}
              rows={6}
              placeholder="Paste Nmap -oX XML or OWASP ZAP JSON output..."
              className="bg-background/60 w-full rounded-md border border-white/10 px-3 py-2 font-mono text-[11px] focus:ring-1 focus:ring-[#00D9FF] focus:outline-none"
            />
            {canWrite && (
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
            )}
          </CardContent>
        </Card>
      </div>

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
