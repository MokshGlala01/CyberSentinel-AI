"use client";

import Link from "next/link";
import { useCallback, useEffect, useState } from "react";
import {
  FileDown,
  FlaskConical,
  HardDrive,
  Plus,
  Radar,
  RefreshCw,
  ShieldCheck,
} from "lucide-react";
import { toast } from "sonner";

import { useAuth } from "@/components/auth/auth-context";
import { RegisterAssetDialog } from "@/components/dashboard/register-asset-dialog";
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
import { DEMO_AUTHORIZED_ASSETS, DEMO_PHASE9_VULNS } from "@/data/phase9-demo-data";
import {
  authorizeAssetApi,
  fetchAssessmentVulnerabilitiesApi,
  fetchAssetsApi,
  generateVulnerabilityPdfApi,
  getApiV1Url,
  updateVulnerabilityApi,
  type AssetRecord,
  type VulnerabilityDetailRecord,
} from "@/lib/api";

const STATUS_OPTIONS = ["open", "patching", "mitigated", "accepted_risk"] as const;

export default function VulnerabilitiesPage() {
  const { accessToken, activeOrgId, activeRole, isDemoMode } = useAuth();
  const [activeTab, setActiveTab] = useState<"findings" | "assets">("findings");
  const [items, setItems] = useState<VulnerabilityDetailRecord[]>(DEMO_PHASE9_VULNS);
  const [assets, setAssets] = useState<AssetRecord[]>(DEMO_AUTHORIZED_ASSETS);
  const [severityFilter, setSeverityFilter] = useState("all");
  const [loading, setLoading] = useState(false);
  const [generatingPdf, setGeneratingPdf] = useState(false);
  const [assetDialogOpen, setAssetDialogOpen] = useState(false);

  const canWrite =
    isDemoMode || activeRole === "administrator" || activeRole === "soc_analyst";
  const isAdmin = isDemoMode || activeRole === "administrator";

  const loadData = useCallback(async () => {
    if (isDemoMode || !accessToken || !activeOrgId) {
      setItems(DEMO_PHASE9_VULNS);
      return;
    }

    setLoading(true);
    const [vulnRes, assetRes] = await Promise.all([
      fetchAssessmentVulnerabilitiesApi(accessToken, activeOrgId, "live"),
      fetchAssetsApi(accessToken, activeOrgId),
    ]);
    setLoading(false);
    if (vulnRes.ok && vulnRes.data) {
      setItems(vulnRes.data);
    } else if (!vulnRes.ok && vulnRes.error) {
      toast.error(`Failed to load vulnerabilities: ${vulnRes.error}`);
    }
    if (assetRes.ok && assetRes.data) {
      setAssets(assetRes.data);
    } else if (!assetRes.ok && assetRes.error) {
      toast.error(`Failed to load assets: ${assetRes.error}`);
    }
  }, [accessToken, activeOrgId, isDemoMode]);

  useEffect(() => {
    const id = requestAnimationFrame(() => {
      void loadData();
    });
    return () => cancelAnimationFrame(id);
  }, [loadData]);

  const handleStatusChange = async (
    vulnId: string,
    nextStatus: "open" | "patching" | "mitigated" | "accepted_risk"
  ) => {
    if (isDemoMode || !accessToken) {
      setItems((prev) =>
        prev.map((v) => (v.id === vulnId ? { ...v, status: nextStatus } : v))
      );
      toast.success(`Updated status to ${nextStatus} (Demo Mode).`);
      return;
    }
    const res = await updateVulnerabilityApi(
      accessToken,
      vulnId,
      { status: nextStatus },
      activeOrgId
    );
    if (!res.ok) {
      toast.error(res.error ?? "Failed to update remediation status");
      return;
    }
    toast.success(`Updated vulnerability status to ${nextStatus}.`);
    await loadData();
  };

  const handleAuthorizeAsset = async (asset: AssetRecord) => {
    if (isDemoMode || !accessToken) {
      setAssets((prev) =>
        prev.map((item) =>
          item.id === asset.id
            ? {
                ...item,
                ownership_confirmed: true,
                authorization_confirmed: true,
                authorized_at: new Date().toISOString(),
                authorization_notes:
                  item.authorization_notes ||
                  "Ownership and authorization confirmed via Vulnerabilities → Assets.",
              }
            : item
        )
      );
      toast.success(`Authorized '${asset.hostname}' (Demo Mode).`);
      return;
    }

    const res = await authorizeAssetApi(
      accessToken,
      asset.id,
      {
        ownership_confirmed: true,
        authorization_confirmed: true,
        authorization_notes:
          asset.authorization_notes ||
          "Ownership and authorization confirmed via Vulnerabilities → Assets.",
      },
      activeOrgId
    );
    if (!res.ok) {
      toast.error(res.error ?? "Failed to authorize asset");
      return;
    }
    toast.success(`Confirmed ownership & authorization for '${asset.hostname}'.`);
    await loadData();
  };

  const handleExportPdf = async () => {
    if (isDemoMode || !accessToken) {
      toast.info("Vulnerability PDF report export preview (Demo Mode)", {
        description:
          "Authenticated analysts generate signed ReportLab PDFs via POST /api/v1/assessment/reports/pdf.",
      });
      return;
    }
    setGeneratingPdf(true);
    const res = await generateVulnerabilityPdfApi(accessToken, activeOrgId);
    setGeneratingPdf(false);
    if (!res.ok || !res.data) {
      toast.error(res.error ?? "Failed to generate PDF report");
      return;
    }
    toast.success(`Generated PDF report (${res.data.findings_included} findings).`);
    if (res.data.signed_url) {
      const url = res.data.signed_url.startsWith("http")
        ? res.data.signed_url
        : `${getApiV1Url().replace(/\/api\/v1$/, "")}${res.data.signed_url}`;
      window.open(url, "_blank", "noopener,noreferrer");
    }
  };

  const filtered =
    severityFilter === "all" ? items : items.filter((v) => v.severity === severityFilter);

  const authorizedCount = assets.filter(
    (a) => a.ownership_confirmed && a.authorization_confirmed
  ).length;

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="font-heading text-xl font-bold">
            Vulnerability Findings &amp; Authorized Assets
          </h2>
          <p className="text-muted-foreground text-xs">
            Findings consolidated from Wazuh vulnerability-detector, Nmap XML, OWASP ZAP,
            and approved HTTP/TLS inspections on authorized lab assets.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          {(isDemoMode || !accessToken) && (
            <Badge variant="warning" className="gap-1 font-mono text-[10px]">
              <FlaskConical className="size-3" />
              DEMO MODE
            </Badge>
          )}
          <Button
            size="xs"
            variant="outline"
            disabled={loading}
            onClick={() => void loadData()}
          >
            <RefreshCw className="size-3" />
            Refresh
          </Button>
          {isAdmin ? (
            <Button size="xs" onClick={() => setAssetDialogOpen(true)}>
              <Plus className="size-3" />
              Register Authorized Asset
            </Button>
          ) : (
            <Badge variant="outline" className="font-mono text-[10px]">
              ROLE: {activeRole ?? "VIEWER"} (ADMIN TO REGISTER)
            </Badge>
          )}
          {canWrite && activeTab === "findings" && (
            <Button
              size="xs"
              variant="outline"
              disabled={generatingPdf}
              onClick={() => void handleExportPdf()}
            >
              <FileDown className="size-3" />
              {generatingPdf ? "Generating PDF..." : "Export PDF Report"}
            </Button>
          )}
        </div>
      </div>

      {/* Tab Switcher: Findings | Assets */}
      <div
        role="tablist"
        aria-label="Vulnerabilities workspace sections"
        className="border-border bg-secondary/40 inline-flex items-center gap-1 rounded-lg border p-1"
      >
        <button
          role="tab"
          type="button"
          aria-selected={activeTab === "findings"}
          onClick={() => setActiveTab("findings")}
          className={`flex items-center gap-1.5 rounded-md px-3 py-1.5 text-xs font-medium transition-colors ${
            activeTab === "findings"
              ? "bg-[#00D9FF]/15 text-[#00D9FF]"
              : "text-muted-foreground hover:text-foreground"
          }`}
        >
          <Radar className="size-3.5" />
          Findings ({items.length})
        </button>
        <button
          role="tab"
          type="button"
          aria-selected={activeTab === "assets"}
          onClick={() => setActiveTab("assets")}
          className={`flex items-center gap-1.5 rounded-md px-3 py-1.5 text-xs font-medium transition-colors ${
            activeTab === "assets"
              ? "bg-[#00D9FF]/15 text-[#00D9FF]"
              : "text-muted-foreground hover:text-foreground"
          }`}
        >
          <HardDrive className="size-3.5" />
          Assets ({assets.length})
        </button>
      </div>

      {activeTab === "findings" ? (
        <Card className="glass-panel">
          <CardHeader className="flex flex-wrap items-center justify-between gap-2 sm:flex-row">
            <div>
              <CardTitle className="flex items-center gap-2 text-base">
                <Radar className="size-4 text-[#00D9FF]" />
                Prioritized Findings &amp; Remediations ({filtered.length})
              </CardTitle>
              <CardDescription className="text-xs">
                Track patch verification from `open` through `mitigated` or
                `accepted_risk`.
              </CardDescription>
            </div>
            <select
              aria-label="Filter severity"
              value={severityFilter}
              onChange={(e) => setSeverityFilter(e.target.value)}
              className="bg-background rounded border border-white/10 px-2.5 py-1 font-mono text-xs"
            >
              <option value="all">All Severities</option>
              <option value="critical">Critical</option>
              <option value="high">High</option>
              <option value="medium">Medium</option>
              <option value="low">Low</option>
              <option value="info">Info</option>
            </select>
          </CardHeader>
          <CardContent className="overflow-x-auto">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>CVE / Finding</TableHead>
                  <TableHead>Asset &amp; Service</TableHead>
                  <TableHead>CVSS</TableHead>
                  <TableHead>Severity</TableHead>
                  <TableHead>Source</TableHead>
                  <TableHead>Remediation Guidance</TableHead>
                  <TableHead>Status</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {filtered.length === 0 ? (
                  <TableRow>
                    <TableCell
                      colSpan={7}
                      className="text-muted-foreground py-6 text-center text-xs"
                    >
                      No vulnerability findings synced yet. Run Wazuh live sync or import
                      Nmap/ZAP reports in Active Scans.
                    </TableCell>
                  </TableRow>
                ) : (
                  filtered.map((vuln) => (
                    <TableRow key={vuln.id}>
                      <TableCell className="font-mono text-xs">
                        <div className="text-primary font-semibold">{vuln.cve_id}</div>
                        {vuln.title && (
                          <div className="text-muted-foreground max-w-[200px] truncate font-sans text-[11px]">
                            {vuln.title}
                          </div>
                        )}
                      </TableCell>
                      <TableCell className="font-mono text-xs">
                        <div>{vuln.hostname ?? "Unbound Endpoint"}</div>
                        <div className="text-muted-foreground text-[10px]">
                          {vuln.package_name ?? vuln.service_name ?? "—"}
                          {vuln.port ? ` :${vuln.port}` : ""}
                        </div>
                      </TableCell>
                      <TableCell className="font-mono text-xs font-bold">
                        {vuln.cvss_score != null ? vuln.cvss_score.toFixed(1) : "—"}
                      </TableCell>
                      <TableCell>
                        <SeverityBadge severity={vuln.severity} />
                      </TableCell>
                      <TableCell className="font-mono text-xs uppercase">
                        {vuln.discovered_by}
                      </TableCell>
                      <TableCell className="text-muted-foreground max-w-xs text-xs">
                        {vuln.remediation ?? "Review vendor security advisory."}
                      </TableCell>
                      <TableCell>
                        {canWrite ? (
                          <select
                            aria-label={`Remediation status for ${vuln.cve_id}`}
                            value={vuln.status}
                            onChange={(e) =>
                              void handleStatusChange(
                                vuln.id,
                                e.target.value as VulnerabilityDetailRecord["status"]
                              )
                            }
                            className="bg-background rounded border border-white/10 px-2 py-1 font-mono text-[11px] uppercase"
                          >
                            {STATUS_OPTIONS.map((opt) => (
                              <option key={opt} value={opt}>
                                {opt}
                              </option>
                            ))}
                          </select>
                        ) : (
                          <Badge variant="outline" className="uppercase">
                            {vuln.status}
                          </Badge>
                        )}
                      </TableCell>
                    </TableRow>
                  ))
                )}
              </TableBody>
            </Table>
          </CardContent>
        </Card>
      ) : (
        <Card className="glass-panel">
          <CardHeader className="flex flex-wrap items-center justify-between gap-2 sm:flex-row">
            <div>
              <CardTitle className="flex items-center gap-2 text-base">
                <ShieldCheck className="size-4 text-[#00D9FF]" />
                Authorized Lab Assets ({authorizedCount} / {assets.length} authorized)
              </CardTitle>
              <CardDescription className="text-xs">
                Register isolated lab machines (RFC 1918 / loopback) with ownership and
                authorization details before approving HTTP/TLS checks or importing scans.
              </CardDescription>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <Button asChild size="xs" variant="outline">
                <Link href="/dashboard/scans">Open Active Scans</Link>
              </Button>
              {isAdmin && (
                <Button size="xs" onClick={() => setAssetDialogOpen(true)}>
                  <Plus className="size-3" />
                  Add Asset
                </Button>
              )}
            </div>
          </CardHeader>
          <CardContent className="overflow-x-auto">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Asset Name</TableHead>
                  <TableHead>Lab IP / URL</TableHead>
                  <TableHead>Operating System</TableHead>
                  <TableHead>Type / Criticality</TableHead>
                  <TableHead>Authorization Status</TableHead>
                  <TableHead>Authorization Notes</TableHead>
                  <TableHead className="text-right">Action</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {assets.length === 0 ? (
                  <TableRow>
                    <TableCell
                      colSpan={7}
                      className="text-muted-foreground py-6 text-center text-xs"
                    >
                      No test assets registered yet. Click &ldquo;Add Asset&rdquo; above
                      to register your isolated lab machine.
                    </TableCell>
                  </TableRow>
                ) : (
                  assets.map((asset) => {
                    const isAuthorized = Boolean(
                      asset.ownership_confirmed && asset.authorization_confirmed
                    );
                    return (
                      <TableRow key={asset.id}>
                        <TableCell className="font-mono text-xs font-semibold">
                          {asset.hostname}
                        </TableCell>
                        <TableCell className="font-mono text-xs">
                          <div>{asset.ip_address}</div>
                          {asset.target_url && (
                            <div className="text-muted-foreground max-w-[180px] truncate text-[10px]">
                              {asset.target_url}
                            </div>
                          )}
                        </TableCell>
                        <TableCell className="text-xs">
                          {asset.os_family ?? "Unspecified"}
                        </TableCell>
                        <TableCell className="font-mono text-xs uppercase">
                          <div>{asset.asset_type}</div>
                          <div className="text-muted-foreground text-[10px]">
                            {asset.criticality}
                          </div>
                        </TableCell>
                        <TableCell>
                          <div className="flex flex-col gap-1">
                            <Badge
                              variant={isAuthorized ? "success" : "warning"}
                              className="w-fit text-[10px]"
                            >
                              {isAuthorized ? "AUTHORIZED" : "UNCONFIRMED"}
                            </Badge>
                            {asset.authorized_at && (
                              <span className="text-muted-foreground font-mono text-[10px]">
                                {new Date(asset.authorized_at).toLocaleDateString()}
                              </span>
                            )}
                          </div>
                        </TableCell>
                        <TableCell className="text-muted-foreground max-w-xs text-xs">
                          {asset.authorization_notes ?? "—"}
                        </TableCell>
                        <TableCell className="text-right">
                          {isAdmin && !isAuthorized ? (
                            <Button
                              size="xs"
                              variant="outline"
                              onClick={() => void handleAuthorizeAsset(asset)}
                            >
                              Authorize
                            </Button>
                          ) : (
                            <span className="text-muted-foreground font-mono text-[10px]">
                              {isAuthorized ? "Verified" : "Admin Only"}
                            </span>
                          )}
                        </TableCell>
                      </TableRow>
                    );
                  })
                )}
              </TableBody>
            </Table>
          </CardContent>
        </Card>
      )}

      <RegisterAssetDialog
        open={assetDialogOpen}
        onOpenChange={setAssetDialogOpen}
        accessToken={accessToken}
        activeOrgId={activeOrgId}
        isDemoMode={isDemoMode || !accessToken}
        defaultAuthorized
        onCreated={async (created) => {
          if (isDemoMode || !accessToken) {
            setAssets((prev) => [created, ...prev]);
          } else {
            await loadData();
          }
          setActiveTab("assets");
        }}
      />
    </div>
  );
}
