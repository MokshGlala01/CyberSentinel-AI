"use client";

import { useCallback, useEffect, useState } from "react";
import { FileDown, FlaskConical, Radar, RefreshCw } from "lucide-react";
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
import { DEMO_PHASE9_VULNS } from "@/data/phase9-demo-data";
import {
  fetchAssessmentVulnerabilitiesApi,
  generateVulnerabilityPdfApi,
  getApiV1Url,
  updateVulnerabilityApi,
  type VulnerabilityDetailRecord,
} from "@/lib/api";

const STATUS_OPTIONS = ["open", "patching", "mitigated", "accepted_risk"] as const;

export default function VulnerabilitiesPage() {
  const { accessToken, activeOrgId, activeRole, isDemoMode } = useAuth();
  const [items, setItems] = useState<VulnerabilityDetailRecord[]>(DEMO_PHASE9_VULNS);
  const [severityFilter, setSeverityFilter] = useState("all");
  const [loading, setLoading] = useState(false);
  const [generatingPdf, setGeneratingPdf] = useState(false);

  const canWrite =
    isDemoMode || activeRole === "administrator" || activeRole === "soc_analyst";

  const loadVulnerabilities = useCallback(async () => {
    if (isDemoMode || !accessToken || !activeOrgId) {
      setItems(DEMO_PHASE9_VULNS);
      return;
    }

    setLoading(true);
    const res = await fetchAssessmentVulnerabilitiesApi(accessToken, activeOrgId, "live");
    setLoading(false);
    if (res.ok && res.data) {
      setItems(res.data);
    }
  }, [accessToken, activeOrgId, isDemoMode]);

  useEffect(() => {
    const id = requestAnimationFrame(() => {
      void loadVulnerabilities();
    });
    return () => cancelAnimationFrame(id);
  }, [loadVulnerabilities]);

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
    await loadVulnerabilities();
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

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="font-heading text-xl font-bold">
            Vulnerability Findings &amp; Remediation
          </h2>
          <p className="text-muted-foreground text-xs">
            Findings consolidated from Wazuh vulnerability-detector, Nmap XML, OWASP ZAP,
            and approved HTTP/TLS inspections.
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
            onClick={() => void loadVulnerabilities()}
          >
            <RefreshCw className="size-3" />
            Refresh
          </Button>
          {canWrite && (
            <Button
              size="xs"
              disabled={generatingPdf}
              onClick={() => void handleExportPdf()}
            >
              <FileDown className="size-3" />
              {generatingPdf ? "Generating PDF..." : "Export PDF Report"}
            </Button>
          )}
        </div>
      </div>

      <Card className="glass-panel">
        <CardHeader className="flex flex-wrap items-center justify-between gap-2 sm:flex-row">
          <div>
            <CardTitle className="flex items-center gap-2 text-base">
              <Radar className="size-4 text-[#00D9FF]" />
              Prioritized Findings &amp; Remediations ({filtered.length})
            </CardTitle>
            <CardDescription className="text-xs">
              Track patch verification from `open` through `mitigated` or `accepted_risk`.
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
    </div>
  );
}
