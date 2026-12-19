"use client";

import { useCallback, useEffect, useState } from "react";
import {
  Eye,
  FileBarChart2,
  FileDown,
  FlaskConical,
  Plus,
  RefreshCw,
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
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { DEMO_REPORT_RECORDS, REPORT_TYPE_CATALOG } from "@/data/phase10-demo-data";
import {
  fetchReportsApi,
  generateReportApi,
  getApiV1Url,
  type Phase10ReportType,
  type ReportCenterRecord,
} from "@/lib/api";

export default function ReportsPage() {
  const { accessToken, activeOrgId, activeRole, isDemoMode } = useAuth();
  const [reports, setReports] = useState<ReportCenterRecord[]>(DEMO_REPORT_RECORDS);
  const [reportType, setReportType] = useState<Phase10ReportType>("daily_security");
  const [reportFormat, setReportFormat] = useState<"pdf" | "csv">("pdf");
  const [filterType, setFilterType] = useState<string>("all");
  const [filterFormat, setFilterFormat] = useState<string>("all");
  const [generating, setGenerating] = useState(false);
  const [previewReport, setPreviewReport] = useState<ReportCenterRecord | null>(null);

  const liveMode = !isDemoMode && Boolean(accessToken && activeOrgId);
  const canGenerate =
    !liveMode || activeRole === "administrator" || activeRole === "soc_analyst";

  const loadReports = useCallback(async () => {
    if (!liveMode || !accessToken || !activeOrgId) {
      setReports(DEMO_REPORT_RECORDS);
      return;
    }
    const res = await fetchReportsApi(accessToken, activeOrgId, {
      reportType: filterType,
      format: filterFormat,
    });
    if (res.ok && res.data) {
      setReports(res.data);
    } else if (!res.ok && res.error) {
      toast.error(`Failed to load reports: ${res.error}`);
    }
  }, [accessToken, activeOrgId, filterFormat, filterType, liveMode]);

  useEffect(() => {
    const id = requestAnimationFrame(() => {
      void loadReports();
    });
    return () => cancelAnimationFrame(id);
  }, [loadReports]);

  const handleGenerate = async () => {
    setGenerating(true);
    if (!liveMode || !accessToken || !activeOrgId) {
      const label =
        REPORT_TYPE_CATALOG.find((t) => t.value === reportType)?.label ?? reportType;
      const nowIso = new Date().toISOString();
      const demoRecord: ReportCenterRecord = {
        id: `demo-rpt-${Date.now()}`,
        organization_id: "demo-org",
        report_code: `RPT-${reportType.slice(0, 3).toUpperCase()}-${Date.now().toString().slice(-6)}`,
        title: label,
        report_type: reportType,
        format: reportFormat,
        status: "ready",
        is_synthetic: true,
        storage_bucket: "reports",
        storage_path: `demo/${reportType}.${reportFormat}`,
        generated_by: null,
        summary_json: {
          executive_summary: `Demo Mode preview generated for ${label} (${reportFormat.toUpperCase()}). Real ReportLab PDFs/CSVs are created on the backend via POST /api/v1/reports/generate.`,
          severity_counts: { critical: 1, high: 1, medium: 2, low: 1, info: 0 },
          recommendations: [
            "Validate findings with authorized SOC analysts.",
            "Keep evidence hashes verified prior to report distribution.",
          ],
          limitations: "Synthetic demonstration data.",
        },
        signed_url: null,
        expires_in_seconds: null,
        created_at: nowIso,
      };
      setReports((prev) => [demoRecord, ...prev]);
      setGenerating(false);
      toast.success(`Generated ${label} (${reportFormat.toUpperCase()}) in Demo Mode.`);
      return;
    }

    const res = await generateReportApi(
      accessToken,
      { report_type: reportType, format: reportFormat, dataset_mode: "live" },
      activeOrgId
    );
    setGenerating(false);
    if (!res.ok || !res.data) {
      toast.error(res.error ?? "Report generation failed");
      return;
    }
    toast.success(`Generated '${res.data.title}' (${res.data.format.toUpperCase()}).`);
    await loadReports();
  };

  const handleDownload = (rpt: ReportCenterRecord) => {
    if (!rpt.signed_url) {
      toast.info("Demo Mode Report Preview", {
        description:
          "Sign in with live backend access to download ReportLab PDFs/CSVs via short-lived signed URLs.",
      });
      setPreviewReport(rpt);
      return;
    }
    const base = getApiV1Url().replace(/\/api\/v1$/, "");
    const url = rpt.signed_url.startsWith("http")
      ? rpt.signed_url
      : `${base}${rpt.signed_url}`;
    window.open(url, "_blank", "noopener,noreferrer");
  };

  const visibleReports = reports.filter((r) => {
    if (filterType !== "all" && r.report_type !== filterType) return false;
    if (filterFormat !== "all" && r.format !== filterFormat) return false;
    return true;
  });

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="font-heading text-xl font-bold">Report Generation Center</h2>
          <p className="text-muted-foreground text-xs">
            Server-side ReportLab PDF &amp; CSV exports covering daily, weekly, incident,
            forensic, vulnerability, ML evaluation, and executive summaries.
          </p>
        </div>
        <div className="flex items-center gap-2">
          {!liveMode && (
            <Badge variant="warning" className="gap-1 font-mono text-[10px]">
              <FlaskConical className="size-3" />
              DEMO REPORTS
            </Badge>
          )}
          <Button size="xs" variant="outline" onClick={() => void loadReports()}>
            <RefreshCw className="size-3" />
            Refresh
          </Button>
        </div>
      </div>

      {/* Generator Panel */}
      <Card className="glass-panel">
        <CardHeader>
          <CardTitle className="flex items-center gap-2 text-base">
            <FileBarChart2 className="size-4 text-[#00D9FF]" />
            Generate Security Report
          </CardTitle>
          <CardDescription className="text-xs">
            PDFs include branding, report ID, timestamp, analyst details, severity
            classification, findings, evidence references, recommendations, limitations,
            and conclusion.
          </CardDescription>
        </CardHeader>
        <CardContent className="flex flex-wrap items-end gap-3">
          <div className="space-y-1">
            <label
              htmlFor="report-type-select"
              className="text-muted-foreground font-mono text-[10px] uppercase"
            >
              Report Type
            </label>
            <select
              id="report-type-select"
              value={reportType}
              onChange={(e) => setReportType(e.target.value as Phase10ReportType)}
              className="bg-background h-9 rounded border border-white/10 px-2.5 font-mono text-xs"
            >
              {REPORT_TYPE_CATALOG.map((opt) => (
                <option key={opt.value} value={opt.value}>
                  {opt.label}
                </option>
              ))}
            </select>
          </div>

          <div className="space-y-1">
            <label
              htmlFor="report-format-select"
              className="text-muted-foreground font-mono text-[10px] uppercase"
            >
              Format
            </label>
            <select
              id="report-format-select"
              value={reportFormat}
              onChange={(e) => setReportFormat(e.target.value as "pdf" | "csv")}
              className="bg-background h-9 rounded border border-white/10 px-2.5 font-mono text-xs"
            >
              <option value="pdf">PDF (ReportLab)</option>
              <option value="csv">CSV Export</option>
            </select>
          </div>

          {canGenerate && (
            <Button size="sm" disabled={generating} onClick={() => void handleGenerate()}>
              <Plus className="size-3.5" />
              {generating ? "Generating..." : "Generate Report"}
            </Button>
          )}
        </CardContent>
      </Card>

      {/* Report History & Filters */}
      <Card className="glass-panel">
        <CardHeader className="flex flex-wrap items-center justify-between gap-2 sm:flex-row">
          <div>
            <CardTitle className="text-base">
              Report History ({visibleReports.length})
            </CardTitle>
            <CardDescription className="text-xs">
              Filter by report type or format, preview structured sections, or download
              via short-lived signed URL.
            </CardDescription>
          </div>
          <div className="flex flex-wrap gap-2">
            <select
              aria-label="Filter report type"
              value={filterType}
              onChange={(e) => setFilterType(e.target.value)}
              className="bg-background rounded border border-white/10 px-2 py-1 font-mono text-xs"
            >
              <option value="all">All Types</option>
              {REPORT_TYPE_CATALOG.map((opt) => (
                <option key={opt.value} value={opt.value}>
                  {opt.label}
                </option>
              ))}
            </select>
            <select
              aria-label="Filter report format"
              value={filterFormat}
              onChange={(e) => setFilterFormat(e.target.value)}
              className="bg-background rounded border border-white/10 px-2 py-1 font-mono text-xs"
            >
              <option value="all">All Formats</option>
              <option value="pdf">PDF</option>
              <option value="csv">CSV</option>
            </select>
          </div>
        </CardHeader>
        <CardContent className="overflow-x-auto">
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Report ID &amp; Title</TableHead>
                <TableHead>Type</TableHead>
                <TableHead>Format</TableHead>
                <TableHead>Data Source</TableHead>
                <TableHead>Generated</TableHead>
                <TableHead className="text-right">Actions</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {visibleReports.length === 0 ? (
                <TableRow>
                  <TableCell
                    colSpan={6}
                    className="text-muted-foreground py-6 text-center text-xs"
                  >
                    No reports match the current filters.
                  </TableCell>
                </TableRow>
              ) : (
                visibleReports.map((rpt) => (
                  <TableRow key={rpt.id}>
                    <TableCell className="text-xs">
                      <div className="font-mono font-semibold text-[#00D9FF]">
                        {rpt.report_code ?? rpt.id.slice(0, 8)}
                      </div>
                      <div className="font-medium">{rpt.title}</div>
                    </TableCell>
                    <TableCell className="font-mono text-xs">{rpt.report_type}</TableCell>
                    <TableCell>
                      <Badge
                        variant="outline"
                        className="font-mono text-[10px] uppercase"
                      >
                        {rpt.format}
                      </Badge>
                    </TableCell>
                    <TableCell>
                      <Badge
                        variant={rpt.is_synthetic ? "warning" : "success"}
                        className="font-mono text-[10px]"
                      >
                        {rpt.is_synthetic ? "DEMO DATA" : "LIVE DB"}
                      </Badge>
                    </TableCell>
                    <TableCell className="font-mono text-[11px]">
                      {new Date(rpt.created_at).toLocaleString()}
                    </TableCell>
                    <TableCell className="text-right">
                      <div className="flex justify-end gap-1.5">
                        <Button
                          size="xs"
                          variant="outline"
                          onClick={() => setPreviewReport(rpt)}
                        >
                          <Eye className="size-3" />
                          Preview
                        </Button>
                        <Button size="xs" onClick={() => handleDownload(rpt)}>
                          <FileDown className="size-3" />
                          Download
                        </Button>
                      </div>
                    </TableCell>
                  </TableRow>
                ))
              )}
            </TableBody>
          </Table>
        </CardContent>
      </Card>

      {/* Preview Modal */}
      <Dialog
        open={Boolean(previewReport)}
        onOpenChange={(open) => !open && setPreviewReport(null)}
      >
        <DialogContent className="max-h-[90vh] max-w-2xl overflow-y-auto">
          {previewReport && (
            <>
              <DialogHeader>
                <DialogTitle className="font-heading text-base">
                  {previewReport.title}
                </DialogTitle>
                <DialogDescription className="font-mono text-xs">
                  {previewReport.report_code ?? previewReport.id} ·{" "}
                  {previewReport.format.toUpperCase()} ·{" "}
                  {previewReport.is_synthetic ? "DEMO DATA" : "LIVE DB"}
                </DialogDescription>
              </DialogHeader>
              <div className="space-y-3 text-xs">
                <div className="bg-background/70 rounded-md border border-white/10 p-3">
                  <p className="mb-1 font-mono text-[10px] font-semibold text-[#00D9FF] uppercase">
                    Executive Summary
                  </p>
                  <p className="text-muted-foreground">
                    {String(previewReport.summary_json?.executive_summary ?? "N/A")}
                  </p>
                </div>
                <div className="bg-background/70 rounded-md border border-white/10 p-3">
                  <p className="mb-1 font-mono text-[10px] font-semibold text-[#00D9FF] uppercase">
                    Severity Counts
                  </p>
                  <pre className="font-mono text-[11px]">
                    {JSON.stringify(
                      previewReport.summary_json?.severity_counts ?? {},
                      null,
                      2
                    )}
                  </pre>
                </div>
                <div className="bg-background/70 rounded-md border border-white/10 p-3">
                  <p className="mb-1 font-mono text-[10px] font-semibold text-[#00D9FF] uppercase">
                    Limitations
                  </p>
                  <p className="text-muted-foreground">
                    {String(previewReport.summary_json?.limitations ?? "N/A")}
                  </p>
                </div>
              </div>
            </>
          )}
        </DialogContent>
      </Dialog>
    </div>
  );
}
