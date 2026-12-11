"use client";

import Link from "next/link";
import { useParams } from "next/navigation";
import { Suspense, useCallback, useEffect, useState } from "react";
import {
  ArrowLeft,
  CheckCircle2,
  Clock,
  Download,
  Eye,
  FileText,
  FlaskConical,
  MessageSquarePlus,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Upload,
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
import { Input } from "@/components/ui/input";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import {
  ACADEMIC_PROTOTYPE_DISCLAIMER,
  buildDemoForensicCaseDetail,
} from "@/data/phase6-demo-data";
import {
  addForensicNoteApi,
  downloadForensicReportBlobApi,
  fetchForensicCaseDetailApi,
  generateForensicReportApi,
  reconstructForensicTimelineApi,
  updateForensicCaseApi,
  uploadEvidenceFileApi,
  verifyEvidenceIntegrityApi,
  type ForensicCaseDetailRecord,
} from "@/lib/api";

async function computeBrowserSha256(file: File): Promise<string> {
  const buf = await file.arrayBuffer();
  const digest = await crypto.subtle.digest("SHA-256", buf);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

function ForensicCaseDetailContent() {
  const params = useParams<{ id: string }>();
  const caseId = params?.id ?? "";
  const { accessToken, activeOrgId, activeRole, isDemoMode } = useAuth();

  const [detail, setDetail] = useState<ForensicCaseDetailRecord | null>(() =>
    buildDemoForensicCaseDetail(caseId)
  );
  const [loading, setLoading] = useState(false);
  const [busy, setBusy] = useState(false);

  // Evidence upload state
  const [uploadFile, setUploadFile] = useState<File | null>(null);
  const [uploadCategory, setUploadCategory] = useState("log_archive");
  const [uploadNotes, setUploadNotes] = useState("");

  // Findings & Report state
  const [findingsDraft, setFindingsDraft] = useState("");
  const [limitationsDraft, setLimitationsDraft] = useState("");
  const [recommendationsDraft, setRecommendationsDraft] = useState("");
  const [noteDraft, setNoteDraft] = useState("");

  const canWrite =
    isDemoMode ||
    (Boolean(accessToken) &&
      (activeRole === "administrator" || activeRole === "soc_analyst"));

  const loadDetail = useCallback(async () => {
    if (!caseId) return;
    if (isDemoMode || !accessToken) {
      const demo = buildDemoForensicCaseDetail(caseId);
      setDetail(demo);
      setFindingsDraft(demo.findings ?? "");
      setLimitationsDraft(demo.limitations ?? "");
      setRecommendationsDraft(demo.recommendations ?? "");
      return;
    }

    setLoading(true);
    const res = await fetchForensicCaseDetailApi(accessToken, caseId, activeOrgId);
    setLoading(false);
    if (!res.ok || !res.data) {
      toast.error(res.error ?? "Failed to load forensic case");
      return;
    }
    setDetail(res.data);
    setFindingsDraft(res.data.findings ?? "");
    setLimitationsDraft(res.data.limitations ?? "");
    setRecommendationsDraft(res.data.recommendations ?? "");
  }, [accessToken, activeOrgId, caseId, isDemoMode]);

  useEffect(() => {
    const id = requestAnimationFrame(() => {
      void loadDetail();
    });
    return () => cancelAnimationFrame(id);
  }, [loadDetail]);

  const handleUploadEvidence = async () => {
    if (!detail || !uploadFile) {
      toast.error("Select a permitted forensic artifact file first.");
      return;
    }
    setBusy(true);

    if (isDemoMode || !accessToken) {
      const ext = `.${uploadFile.name.split(".").pop()?.toLowerCase() ?? ""}`;
      if ([".exe", ".dll", ".bat", ".ps1", ".sh", ".vbs"].includes(ext)) {
        setBusy(false);
        toast.error(`Rejected disallowed executable extension '${ext}'`);
        return;
      }
      const sha = await computeBrowserSha256(uploadFile);
      const now = new Date().toISOString();
      setDetail((prev) =>
        prev
          ? {
              ...prev,
              evidence_count: prev.evidence_count + 1,
              verified_evidence_count: prev.verified_evidence_count + 1,
              evidence_files: [
                {
                  id: `ev-demo-${Date.now()}`,
                  organization_id: prev.organization_id,
                  case_id: prev.id,
                  incident_id: prev.incident_id,
                  original_filename: uploadFile.name,
                  storage_location: `private-vault://evidence/${prev.organization_id}/cases/${prev.id}/${crypto.randomUUID()}${ext}`,
                  artifact_type: "log_bundle",
                  category: uploadCategory,
                  mime_type: uploadFile.type || "application/octet-stream",
                  file_size_bytes: uploadFile.size,
                  sha256_hash: sha,
                  uploaded_by: "demo",
                  uploaded_by_name: "SOC Examiner (Demo)",
                  collection_timestamp: now,
                  integrity_status: "verified",
                  last_verified_at: now,
                },
                ...prev.evidence_files,
              ],
            }
          : prev
      );
      setUploadFile(null);
      setUploadNotes("");
      setBusy(false);
      toast.success(`Preserved ${uploadFile.name} cleanly (SHA-256 computed)`);
      return;
    }

    const res = await uploadEvidenceFileApi(
      accessToken,
      {
        file: uploadFile,
        case_id: detail.id,
        category: uploadCategory,
        notes: uploadNotes.trim() || undefined,
      },
      activeOrgId
    );
    setBusy(false);
    if (!res.ok || !res.data) {
      toast.error(res.error ?? "Evidence upload rejected");
      return;
    }
    setUploadFile(null);
    setUploadNotes("");
    toast.success(
      `Uploaded '${res.data.original_filename}' (SHA-256: ${res.data.sha256_hash.slice(0, 12)}...)`
    );
    await loadDetail();
  };

  const handleVerifyArtifact = async (evidenceId: string) => {
    setBusy(true);
    if (isDemoMode || !accessToken) {
      setBusy(false);
      toast.success(
        "SHA-256 digest & append-only custody chain verified intact (Demo Mode)"
      );
      return;
    }
    const res = await verifyEvidenceIntegrityApi(accessToken, evidenceId, activeOrgId);
    setBusy(false);
    if (!res.ok || !res.data) {
      toast.error(res.error ?? "Integrity verification failed");
      return;
    }
    if (res.data.integrity_status === "verified") {
      toast.success(res.data.message);
    } else {
      toast.error(res.data.message);
    }
    await loadDetail();
  };

  const handleReconstructTimeline = async () => {
    if (!detail) return;
    setBusy(true);
    if (isDemoMode || !accessToken) {
      setBusy(false);
      toast.success(
        `Reconstructed ${detail.reconstructed_timeline.length} chronological events (Demo Mode)`
      );
      return;
    }
    const res = await reconstructForensicTimelineApi(accessToken, detail.id, activeOrgId);
    setBusy(false);
    if (!res.ok || !res.data) {
      toast.error(res.error ?? "Failed to reconstruct timeline");
      return;
    }
    toast.success(`Reconstructed ${res.data.length} chronological timeline entries`);
    await loadDetail();
  };

  const handleSaveFindings = async () => {
    if (!detail) return;
    setBusy(true);
    if (isDemoMode || !accessToken) {
      setDetail((prev) =>
        prev
          ? {
              ...prev,
              findings: findingsDraft,
              limitations: limitationsDraft,
              recommendations: recommendationsDraft,
            }
          : prev
      );
      setBusy(false);
      toast.success("Updated forensic findings (Demo Mode)");
      return;
    }
    const res = await updateForensicCaseApi(
      accessToken,
      detail.id,
      {
        findings: findingsDraft,
        limitations: limitationsDraft,
        recommendations: recommendationsDraft,
      },
      activeOrgId
    );
    setBusy(false);
    if (!res.ok) {
      toast.error(res.error ?? "Failed to save case findings");
      return;
    }
    toast.success("Saved forensic findings, limitations & recommendations");
    await loadDetail();
  };

  const handleAddNote = async () => {
    if (!detail || !noteDraft.trim()) return;
    setBusy(true);
    if (isDemoMode || !accessToken) {
      setDetail((prev) =>
        prev
          ? {
              ...prev,
              notes: [
                {
                  id: `fn-${Date.now()}`,
                  incident_id: prev.incident_id,
                  forensic_case_id: prev.id,
                  author_id: "demo",
                  author_name: "SOC Examiner (Demo)",
                  content: noteDraft.trim(),
                  is_pinned: false,
                  created_at: new Date().toISOString(),
                },
                ...prev.notes,
              ],
            }
          : prev
      );
      setNoteDraft("");
      setBusy(false);
      toast.success("Recorded forensic note (Demo Mode)");
      return;
    }
    const res = await addForensicNoteApi(
      accessToken,
      detail.id,
      { content: noteDraft.trim() },
      activeOrgId
    );
    setBusy(false);
    if (!res.ok) {
      toast.error(res.error ?? "Failed to add note");
      return;
    }
    setNoteDraft("");
    toast.success("Added forensic investigation note");
    await loadDetail();
  };

  const handleGeneratePdf = async () => {
    if (!detail) return;
    setBusy(true);
    if (isDemoMode || !accessToken) {
      setBusy(false);
      toast.success(
        "ReportLab PDF preview generated (sign in to download server-rendered PDF artifact)"
      );
      return;
    }
    const res = await generateForensicReportApi(accessToken, detail.id, activeOrgId);
    setBusy(false);
    if (!res.ok || !res.data) {
      toast.error(res.error ?? "PDF generation failed");
      return;
    }
    toast.success(`Generated ${res.data.title}`);
    await loadDetail();
  };

  const handleDownloadPdf = async (reportId: string, caseNumber: string) => {
    if (isDemoMode || !accessToken) {
      const content = [
        `CYBERSENTINEL AI FORENSIC REPORT (${caseNumber})`,
        "",
        ACADEMIC_PROTOTYPE_DISCLAIMER,
        "",
        `Findings: ${detail?.findings ?? ""}`,
        `Evidence Count: ${detail?.evidence_files.length ?? 0}`,
      ].join("\n");
      const blob = new Blob([content], { type: "text/plain;charset=utf-8" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `${caseNumber}-demo-summary.txt`;
      a.click();
      URL.revokeObjectURL(url);
      toast.info("Downloaded Demo summary (Live ReportLab PDF requires login)");
      return;
    }

    const res = await downloadForensicReportBlobApi(accessToken, reportId, activeOrgId);
    if (!res.ok || !res.blob) {
      toast.error(res.error ?? "Failed to download PDF report");
      return;
    }
    const url = URL.createObjectURL(res.blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `${caseNumber}-forensic-report.pdf`;
    a.click();
    URL.revokeObjectURL(url);
    toast.success("Downloaded ReportLab PDF forensic report");
  };

  if (loading && !detail) {
    return (
      <div className="text-muted-foreground py-12 text-center text-sm">
        Loading forensic investigation workspace...
      </div>
    );
  }

  if (!detail) {
    return null;
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-col justify-between gap-4 lg:flex-row lg:items-start">
        <div className="space-y-2">
          <Button asChild size="xs" variant="ghost" className="px-0">
            <Link href="/dashboard/forensics">
              <ArrowLeft className="size-3.5" />
              All Forensic Cases
            </Link>
          </Button>
          <div className="flex flex-wrap items-center gap-2">
            <span className="text-primary font-mono text-sm font-bold">
              {detail.case_number}
            </span>
            <SeverityBadge severity={detail.priority ?? "high"} />
            <Badge variant="default" className="font-mono text-[10px] uppercase">
              {detail.status.replace("_", " ")}
            </Badge>
            <Badge variant="outline" className="font-mono text-[10px]">
              Incident: {detail.incident_case_number ?? detail.incident_id.slice(0, 8)}
            </Badge>
          </div>
          <h2 className="font-heading text-xl font-bold">{detail.title}</h2>
          {detail.summary && (
            <p className="text-muted-foreground max-w-3xl text-xs">{detail.summary}</p>
          )}
        </div>

        <div className="flex flex-wrap gap-2">
          <Button asChild size="sm" variant="outline">
            <Link href={`/dashboard/incidents/${detail.incident_id}`}>
              View Linked Incident
            </Link>
          </Button>
          {canWrite && (
            <Button size="sm" disabled={busy} onClick={() => void handleGeneratePdf()}>
              <FileText className="size-3.5" />
              Generate PDF Report
            </Button>
          )}
        </div>
      </div>

      <div className="flex items-start gap-2 rounded-lg border border-amber-500/30 bg-amber-500/10 p-3 text-xs text-amber-300">
        <FlaskConical className="mt-0.5 size-4 shrink-0 text-amber-400" />
        <span>
          {ACADEMIC_PROTOTYPE_DISCLAIMER} Evidence files are never executed or sent
          automatically to external AI services.
        </span>
      </div>

      <Tabs defaultValue="evidence" className="space-y-4">
        <TabsList className="flex h-auto w-full flex-wrap justify-start gap-1.5 p-1.5 group-data-[orientation=horizontal]/tabs:h-auto [&_[data-slot=tabs-trigger]]:h-8 [&_[data-slot=tabs-trigger]]:flex-none">
          <TabsTrigger value="evidence">
            Evidence ({detail.evidence_files.length})
          </TabsTrigger>
          <TabsTrigger value="timeline">
            Reconstructed Timeline ({detail.reconstructed_timeline.length})
          </TabsTrigger>
          <TabsTrigger value="findings">Findings, Notes &amp; Limitations</TabsTrigger>
          <TabsTrigger value="reports">
            Forensic PDF Reports ({detail.reports.length})
          </TabsTrigger>
        </TabsList>

        {/* Evidence Upload & Inventory */}
        <TabsContent value="evidence" className="space-y-4">
          {canWrite && (
            <Card className="glass-panel">
              <CardHeader className="pb-3">
                <CardTitle className="flex items-center gap-2 text-base">
                  <Upload className="size-4 text-[#00D9FF]" />
                  Upload Permitted Evidence Artifact
                </CardTitle>
                <CardDescription className="text-xs">
                  Allowed: .pcap, .pcapng, .log, .txt, .json, .csv, .xml, .pdf, .png,
                  .jpg, .evtx, .dmp, .zip. Executables (.exe, .ps1, .bat) are blocked.
                  SHA-256 is computed on the backend with randomized private storage keys.
                </CardDescription>
              </CardHeader>
              <CardContent className="grid gap-3 md:grid-cols-4">
                <Input
                  type="file"
                  onChange={(e) => setUploadFile(e.target.files?.[0] ?? null)}
                  className="text-xs md:col-span-2"
                />
                <select
                  aria-label="Evidence category"
                  value={uploadCategory}
                  onChange={(e) => setUploadCategory(e.target.value)}
                  className="border-input bg-background h-9 rounded-md border px-2.5 text-xs"
                >
                  <option value="log_archive">Log Archive</option>
                  <option value="network_capture">Network Capture (PCAP)</option>
                  <option value="volatile_memory">Volatile Memory Dump</option>
                  <option value="disk_artifact">Disk Artifact</option>
                  <option value="host_artifact">Host Artifact</option>
                  <option value="security_report">Security Report</option>
                  <option value="document">Document</option>
                </select>
                <Button
                  size="sm"
                  disabled={busy || !uploadFile}
                  onClick={() => void handleUploadEvidence()}
                >
                  <ShieldCheck className="size-3.5" />
                  Preserve &amp; Hash
                </Button>
                <Input
                  value={uploadNotes}
                  onChange={(e) => setUploadNotes(e.target.value)}
                  placeholder="Optional acquisition / chain-of-custody notes..."
                  className="h-9 text-xs md:col-span-4"
                />
              </CardContent>
            </Card>
          )}

          <Card className="glass-panel">
            <CardHeader>
              <CardTitle className="text-base">
                Case Evidence Inventory ({detail.evidence_files.length})
              </CardTitle>
            </CardHeader>
            <CardContent>
              <div className="overflow-x-auto">
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>Filename</TableHead>
                      <TableHead>Category &amp; MIME</TableHead>
                      <TableHead>Size</TableHead>
                      <TableHead>SHA-256 Hash</TableHead>
                      <TableHead>Integrity</TableHead>
                      <TableHead className="text-right">Actions</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {detail.evidence_files.length === 0 ? (
                      <TableRow>
                        <TableCell
                          colSpan={6}
                          className="text-muted-foreground py-6 text-center text-xs"
                        >
                          No evidence artifacts preserved in this case yet.
                        </TableCell>
                      </TableRow>
                    ) : (
                      detail.evidence_files.map((ev) => (
                        <TableRow key={ev.id}>
                          <TableCell className="text-xs font-medium">
                            <div>{ev.original_filename}</div>
                            <div className="text-muted-foreground font-mono text-[10px]">
                              {ev.id.slice(0, 8)}
                            </div>
                          </TableCell>
                          <TableCell className="font-mono text-xs">
                            <div>{ev.category}</div>
                            <div className="text-muted-foreground text-[10px]">
                              {ev.mime_type ?? "unknown"}
                            </div>
                          </TableCell>
                          <TableCell className="font-mono text-xs">
                            {ev.file_size_bytes} B
                          </TableCell>
                          <TableCell className="max-w-[180px] truncate font-mono text-[11px]">
                            {ev.sha256_hash}
                          </TableCell>
                          <TableCell>
                            <Badge
                              variant={
                                ev.integrity_status === "verified"
                                  ? "success"
                                  : ev.integrity_status === "mismatch"
                                    ? "destructive"
                                    : "warning"
                              }
                              className="gap-1 font-mono text-[10px] uppercase"
                            >
                              {ev.integrity_status === "verified" ? (
                                <CheckCircle2 className="size-3" />
                              ) : (
                                <ShieldAlert className="size-3" />
                              )}
                              {ev.integrity_status}
                            </Badge>
                          </TableCell>
                          <TableCell className="text-right">
                            <div className="flex justify-end gap-1.5">
                              {canWrite && (
                                <Button
                                  size="xs"
                                  variant="outline"
                                  disabled={busy}
                                  onClick={() => void handleVerifyArtifact(ev.id)}
                                >
                                  <RefreshCw className="size-3" />
                                  Verify
                                </Button>
                              )}
                              <Button asChild size="xs">
                                <Link href={`/dashboard/evidence/${ev.id}`}>
                                  <Eye className="size-3" />
                                  Inspect
                                </Link>
                              </Button>
                            </div>
                          </TableCell>
                        </TableRow>
                      ))
                    )}
                  </TableBody>
                </Table>
              </div>
            </CardContent>
          </Card>
        </TabsContent>

        {/* Reconstructed Timeline */}
        <TabsContent value="timeline">
          <Card className="glass-panel">
            <CardHeader className="flex flex-col justify-between gap-3 sm:flex-row sm:items-center">
              <div>
                <CardTitle className="flex items-center gap-2 text-base">
                  <Clock className="size-4 text-[#00D9FF]" />
                  Reconstructed Forensic Timeline
                </CardTitle>
                <CardDescription className="text-xs">
                  Chronologically correlates SIEM telemetry, alerts, incident actions,
                  evidence acquisition, and examiner notes.
                </CardDescription>
              </div>
              {canWrite && (
                <Button
                  size="xs"
                  variant="outline"
                  disabled={busy}
                  onClick={() => void handleReconstructTimeline()}
                >
                  <RefreshCw className="size-3" />
                  Reconstruct Timeline
                </Button>
              )}
            </CardHeader>
            <CardContent className="space-y-3">
              {detail.reconstructed_timeline.length === 0 ? (
                <p className="text-muted-foreground text-xs">
                  Click &ldquo;Reconstruct Timeline&rdquo; to aggregate timestamps.
                </p>
              ) : (
                detail.reconstructed_timeline.map((item, idx) => (
                  <div
                    key={`${item.timestamp}-${idx}`}
                    className="border-border/70 relative border-l-2 pl-4 text-xs"
                  >
                    <span className="absolute top-1.5 -left-[5px] size-2 rounded-full bg-[#00D9FF]" />
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-mono text-[11px] text-[#00D9FF]">
                        {item.timestamp}
                      </span>
                      <Badge variant="outline" className="font-mono text-[10px]">
                        {item.source}
                      </Badge>
                      <Badge variant="purple" className="font-mono text-[10px]">
                        {item.event_type}
                      </Badge>
                    </div>
                    <p className="mt-1">{item.description}</p>
                  </div>
                ))
              )}
            </CardContent>
          </Card>
        </TabsContent>

        {/* Findings & Notes */}
        <TabsContent value="findings" className="grid gap-4 lg:grid-cols-2">
          <Card className="glass-panel">
            <CardHeader>
              <CardTitle className="text-base">
                Examiner Findings &amp; Limitations
              </CardTitle>
            </CardHeader>
            <CardContent className="space-y-3">
              <div className="space-y-1">
                <label className="text-xs font-medium">Investigation Findings</label>
                <textarea
                  rows={3}
                  value={findingsDraft}
                  onChange={(e) => setFindingsDraft(e.target.value)}
                  disabled={!canWrite}
                  className="border-input bg-background w-full rounded-md border p-2 text-xs"
                />
              </div>
              <div className="space-y-1">
                <label className="text-xs font-medium">
                  Limitations &amp; Academic Scope
                </label>
                <textarea
                  rows={3}
                  value={limitationsDraft}
                  onChange={(e) => setLimitationsDraft(e.target.value)}
                  disabled={!canWrite}
                  className="border-input bg-background w-full rounded-md border p-2 text-xs"
                />
              </div>
              <div className="space-y-1">
                <label className="text-xs font-medium">Recommendations</label>
                <textarea
                  rows={3}
                  value={recommendationsDraft}
                  onChange={(e) => setRecommendationsDraft(e.target.value)}
                  disabled={!canWrite}
                  className="border-input bg-background w-full rounded-md border p-2 text-xs"
                />
              </div>
              {canWrite && (
                <div className="flex justify-end">
                  <Button
                    size="sm"
                    disabled={busy}
                    onClick={() => void handleSaveFindings()}
                  >
                    Save Report Sections
                  </Button>
                </div>
              )}
            </CardContent>
          </Card>

          <Card className="glass-panel">
            <CardHeader>
              <CardTitle className="text-base">
                Forensic Investigation Notes ({detail.notes.length})
              </CardTitle>
            </CardHeader>
            <CardContent className="space-y-4">
              {canWrite && (
                <div className="space-y-2 rounded-lg border p-3">
                  <textarea
                    rows={3}
                    value={noteDraft}
                    onChange={(e) => setNoteDraft(e.target.value)}
                    placeholder="Record examination observations or hash cross-checks..."
                    className="border-input bg-background w-full rounded-md border p-2 text-xs"
                  />
                  <div className="flex justify-end">
                    <Button
                      size="xs"
                      disabled={busy || !noteDraft.trim()}
                      onClick={() => void handleAddNote()}
                    >
                      <MessageSquarePlus className="size-3.5" />
                      Add Forensic Note
                    </Button>
                  </div>
                </div>
              )}

              <div className="space-y-2">
                {detail.notes.map((n) => (
                  <div key={n.id} className="rounded-md border p-3 text-xs">
                    <div className="flex items-center justify-between">
                      <span className="font-semibold">{n.author_name ?? "Examiner"}</span>
                      <span className="text-muted-foreground font-mono text-[10px]">
                        {new Date(n.created_at).toLocaleString()}
                      </span>
                    </div>
                    <p className="mt-1 whitespace-pre-wrap">{n.content}</p>
                  </div>
                ))}
              </div>
            </CardContent>
          </Card>
        </TabsContent>

        {/* ReportLab PDF Reports */}
        <TabsContent value="reports">
          <Card className="glass-panel">
            <CardHeader className="flex flex-col justify-between gap-3 sm:flex-row sm:items-center">
              <div>
                <CardTitle className="text-base">
                  Generated ReportLab PDF Reports ({detail.reports.length})
                </CardTitle>
                <CardDescription className="text-xs">
                  Includes evidence inventory, SHA-256 hashes, chain-of-custody history,
                  timeline, findings, limitations &amp; disclaimer.
                </CardDescription>
              </div>
              {canWrite && (
                <Button
                  size="sm"
                  disabled={busy}
                  onClick={() => void handleGeneratePdf()}
                >
                  <FileText className="size-3.5" />
                  Generate New PDF
                </Button>
              )}
            </CardHeader>
            <CardContent className="space-y-3">
              {detail.reports.length === 0 ? (
                <p className="text-muted-foreground text-xs">
                  No PDF forensic reports generated for this case yet.
                </p>
              ) : (
                detail.reports.map((rep) => (
                  <div
                    key={rep.id}
                    className="flex flex-col justify-between gap-3 rounded-lg border p-3 text-xs sm:flex-row sm:items-center"
                  >
                    <div className="space-y-1">
                      <div className="font-semibold">{rep.title}</div>
                      <div className="text-muted-foreground font-mono text-[11px]">
                        Generated by {rep.generated_by_name ?? "Examiner"} ·{" "}
                        {new Date(rep.created_at).toLocaleString()}
                      </div>
                    </div>
                    <Button
                      size="xs"
                      variant="outline"
                      onClick={() => void handleDownloadPdf(rep.id, detail.case_number)}
                    >
                      <Download className="size-3.5" />
                      Download PDF
                    </Button>
                  </div>
                ))
              )}
            </CardContent>
          </Card>
        </TabsContent>
      </Tabs>
    </div>
  );
}

export default function ForensicCaseDetailPage() {
  return (
    <Suspense
      fallback={
        <div className="text-muted-foreground py-12 text-center text-sm">
          Loading forensic case workspace...
        </div>
      }
    >
      <ForensicCaseDetailContent />
    </Suspense>
  );
}
