"use client";

import Link from "next/link";
import { useCallback, useEffect, useMemo, useState } from "react";
import {
  CheckCircle2,
  Copy,
  Eye,
  FlaskConical,
  FolderLock,
  Link2,
  Plus,
  RefreshCw,
  Search,
  ShieldAlert,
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
import { Input } from "@/components/ui/input";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import {
  ACADEMIC_PROTOTYPE_DISCLAIMER,
  PHASE6_DEMO_CASES,
  PHASE6_DEMO_EVIDENCE,
} from "@/data/phase6-demo-data";
import {
  fetchEvidenceListApi,
  fetchForensicCasesApi,
  issueEvidenceSignedUrlApi,
  uploadEvidenceFileApi,
  verifyEvidenceIntegrityApi,
  type EvidenceFileRecord,
  type ForensicCaseRecord,
} from "@/lib/api";

async function computeBrowserSha256(file: File): Promise<string> {
  const buf = await file.arrayBuffer();
  const digest = await crypto.subtle.digest("SHA-256", buf);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

export default function EvidencePage() {
  const { accessToken, activeOrgId, activeRole, isDemoMode } = useAuth();

  const [evidence, setEvidence] = useState<EvidenceFileRecord[]>(PHASE6_DEMO_EVIDENCE);
  const [cases, setCases] = useState<ForensicCaseRecord[]>(PHASE6_DEMO_CASES);
  const [loading, setLoading] = useState(false);
  const [busyId, setBusyId] = useState<string | null>(null);

  // Filters
  const [query, setQuery] = useState("");
  const [categoryFilter, setCategoryFilter] = useState("all");
  const [integrityFilter, setIntegrityFilter] = useState("all");

  // Upload dialog
  const [uploadOpen, setUploadOpen] = useState(false);
  const [selectedCaseId, setSelectedCaseId] = useState(PHASE6_DEMO_CASES[0]?.id ?? "");
  const [uploadFile, setUploadFile] = useState<File | null>(null);
  const [uploadCategory, setUploadCategory] = useState("log_archive");
  const [uploadNotes, setUploadNotes] = useState("");
  const [uploading, setUploading] = useState(false);

  const canWrite =
    isDemoMode ||
    (Boolean(accessToken) &&
      (activeRole === "administrator" || activeRole === "soc_analyst"));

  const loadEvidence = useCallback(async () => {
    if (isDemoMode || !accessToken) return;
    setLoading(true);
    const [evRes, caseRes] = await Promise.all([
      fetchEvidenceListApi(
        accessToken,
        {
          category: categoryFilter,
          integrity_status: integrityFilter,
          q: query || undefined,
        },
        activeOrgId
      ),
      fetchForensicCasesApi(accessToken, activeOrgId),
    ]);
    if (evRes.ok && evRes.data) setEvidence(evRes.data);
    if (caseRes.ok && caseRes.data) {
      setCases(caseRes.data);
      if (caseRes.data[0] && !selectedCaseId) {
        setSelectedCaseId(caseRes.data[0].id);
      }
    }
    setLoading(false);
  }, [
    accessToken,
    activeOrgId,
    categoryFilter,
    integrityFilter,
    isDemoMode,
    query,
    selectedCaseId,
  ]);

  useEffect(() => {
    const id = requestAnimationFrame(() => {
      void loadEvidence();
    });
    return () => cancelAnimationFrame(id);
  }, [loadEvidence]);

  const displayedEvidence = useMemo(() => {
    if (!isDemoMode && accessToken) return evidence;
    return evidence.filter((ev) => {
      if (categoryFilter !== "all" && ev.category !== categoryFilter) return false;
      if (integrityFilter !== "all" && ev.integrity_status !== integrityFilter)
        return false;
      if (query.trim()) {
        const needle = query.trim().toLowerCase();
        return (
          ev.original_filename.toLowerCase().includes(needle) ||
          ev.sha256_hash.toLowerCase().includes(needle) ||
          ev.category.toLowerCase().includes(needle)
        );
      }
      return true;
    });
  }, [accessToken, categoryFilter, evidence, integrityFilter, isDemoMode, query]);

  const handleUpload = async () => {
    if (!uploadFile || !selectedCaseId) {
      toast.error("Select a forensic case and permitted file to upload.");
      return;
    }
    setUploading(true);

    if (isDemoMode || !accessToken) {
      const ext = `.${uploadFile.name.split(".").pop()?.toLowerCase() ?? ""}`;
      if ([".exe", ".dll", ".bat", ".ps1", ".sh", ".vbs"].includes(ext)) {
        setUploading(false);
        toast.error(`Rejected disallowed executable extension '${ext}'`);
        return;
      }
      const sha = await computeBrowserSha256(uploadFile);
      const linkedCase = cases.find((c) => c.id === selectedCaseId);
      const now = new Date().toISOString();
      const rec: EvidenceFileRecord = {
        id: `ev-demo-${Date.now()}`,
        organization_id: "11111111-1111-4111-8111-111111111111",
        case_id: selectedCaseId,
        incident_id: linkedCase?.incident_id ?? "99999999-0001-4000-8000-000000000001",
        original_filename: uploadFile.name,
        storage_location: `private-vault://evidence/11111111/cases/${selectedCaseId}/${crypto.randomUUID()}${ext}`,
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
      };
      setEvidence((prev) => [rec, ...prev]);
      setUploading(false);
      setUploadOpen(false);
      setUploadFile(null);
      setUploadNotes("");
      toast.success(`Preserved ${rec.original_filename} (Demo SHA-256 verified)`);
      return;
    }

    const res = await uploadEvidenceFileApi(
      accessToken,
      {
        file: uploadFile,
        case_id: selectedCaseId,
        category: uploadCategory,
        notes: uploadNotes.trim() || undefined,
      },
      activeOrgId
    );
    setUploading(false);
    if (!res.ok || !res.data) {
      toast.error(res.error ?? "Evidence upload failed");
      return;
    }
    toast.success(`Uploaded '${res.data.original_filename}' to private vault`);
    setUploadOpen(false);
    setUploadFile(null);
    setUploadNotes("");
    await loadEvidence();
  };

  const handleVerify = async (evidenceId: string) => {
    setBusyId(evidenceId);
    if (isDemoMode || !accessToken) {
      setBusyId(null);
      toast.success("SHA-256 digest & custody chain verified (Demo Mode)");
      return;
    }
    const res = await verifyEvidenceIntegrityApi(accessToken, evidenceId, activeOrgId);
    setBusyId(null);
    if (!res.ok || !res.data) {
      toast.error(res.error ?? "Verification failed");
      return;
    }
    if (res.data.integrity_status === "verified") {
      toast.success(res.data.message);
    } else {
      toast.error(res.data.message);
    }
    await loadEvidence();
  };

  const handleSignedUrl = async (item: EvidenceFileRecord) => {
    if (isDemoMode || !accessToken) {
      toast.info("Signed URL preview (Demo Mode)", {
        description: `Private bucket 'evidence' issues expiring signed URLs via POST /api/v1/evidence/${item.id}/signed-url.`,
      });
      return;
    }
    setBusyId(item.id);
    const res = await issueEvidenceSignedUrlApi(accessToken, item.id, activeOrgId);
    setBusyId(null);
    if (!res.ok || !res.data) {
      toast.error(res.error ?? "Unable to issue signed URL");
      return;
    }
    toast.success(`Issued ${res.data.expires_in_seconds}s expiring URL`, {
      description: res.data.scoped_path,
    });
  };

  const copyHash = (sha256: string) => {
    if (typeof navigator !== "undefined" && navigator.clipboard) {
      void navigator.clipboard.writeText(sha256);
    }
    toast.success("SHA-256 digest copied to clipboard");
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col justify-between gap-4 sm:flex-row sm:items-center">
        <div>
          <h2 className="font-heading text-xl font-bold">Digital Evidence Vault</h2>
          <p className="text-muted-foreground text-xs">
            Private encrypted evidence repository with server-side SHA-256 hashing, MIME
            inspection, expiring signed URLs, and append-only chain of custody.
          </p>
        </div>

        <div className="flex flex-wrap gap-2">
          <Button asChild size="sm" variant="outline">
            <Link href="/dashboard/forensics">Forensic Cases</Link>
          </Button>
          {canWrite && (
            <Button size="sm" onClick={() => setUploadOpen(true)}>
              <Plus className="size-3.5" />
              Upload Evidence
            </Button>
          )}
        </div>
      </div>

      <div className="flex items-start gap-2 rounded-lg border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-xs text-amber-300">
        <FlaskConical className="mt-0.5 size-4 shrink-0 text-amber-400" />
        <span>
          {ACADEMIC_PROTOTYPE_DISCLAIMER}{" "}
          {(isDemoMode || !accessToken) && "(Demo Mode fallback active.)"}
        </span>
      </div>

      <Card className="glass-panel">
        <CardHeader className="flex flex-col gap-3 lg:flex-row lg:items-center lg:justify-between">
          <div>
            <CardTitle className="flex items-center gap-2 text-base">
              <FolderLock className="size-4 text-[#00D9FF]" />
              Preserved Evidence Artifacts ({displayedEvidence.length})
            </CardTitle>
            <CardDescription className="text-xs">
              Click Inspect on any artifact to open its SHA-256 verification panel,
              chain-of-custody ledger, and access history.
            </CardDescription>
          </div>
          <div className="flex flex-wrap gap-2">
            <div className="relative min-w-[210px]">
              <Search className="text-muted-foreground absolute top-2.5 left-2.5 size-4" />
              <Input
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder="Search filename or SHA-256..."
                className="h-9 pl-8 text-xs"
              />
            </div>
            <select
              aria-label="Filter by category"
              value={categoryFilter}
              onChange={(e) => setCategoryFilter(e.target.value)}
              className="border-input bg-background h-9 rounded-md border px-2.5 text-xs"
            >
              <option value="all">All Categories</option>
              <option value="log_archive">Log Archive</option>
              <option value="network_capture">Network Capture</option>
              <option value="volatile_memory">Volatile Memory</option>
              <option value="disk_artifact">Disk Artifact</option>
              <option value="host_artifact">Host Artifact</option>
              <option value="security_report">Security Report</option>
              <option value="document">Document</option>
            </select>
            <select
              aria-label="Filter by integrity status"
              value={integrityFilter}
              onChange={(e) => setIntegrityFilter(e.target.value)}
              className="border-input bg-background h-9 rounded-md border px-2.5 text-xs"
            >
              <option value="all">All Integrity States</option>
              <option value="verified">Verified</option>
              <option value="mismatch">Mismatch</option>
              <option value="pending">Pending</option>
            </select>
          </div>
        </CardHeader>

        <CardContent>
          <div className="overflow-x-auto">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Original Filename</TableHead>
                  <TableHead>Category &amp; MIME</TableHead>
                  <TableHead>Size</TableHead>
                  <TableHead>SHA-256 Hash</TableHead>
                  <TableHead>Integrity Status</TableHead>
                  <TableHead>Collected</TableHead>
                  <TableHead className="text-right">Actions</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {loading && (
                  <TableRow>
                    <TableCell
                      colSpan={7}
                      className="text-muted-foreground py-8 text-center text-xs"
                    >
                      Loading evidence vault...
                    </TableCell>
                  </TableRow>
                )}
                {!loading && displayedEvidence.length === 0 && (
                  <TableRow>
                    <TableCell
                      colSpan={7}
                      className="text-muted-foreground py-8 text-center text-xs"
                    >
                      No evidence files match your filters.
                    </TableCell>
                  </TableRow>
                )}
                {displayedEvidence.map((item) => (
                  <TableRow key={item.id}>
                    <TableCell className="text-xs font-medium">
                      <div>{item.original_filename}</div>
                      <div className="text-muted-foreground font-mono text-[10px]">
                        ID: {item.id.slice(0, 8)}
                      </div>
                    </TableCell>
                    <TableCell className="font-mono text-xs">
                      <div>{item.category}</div>
                      <div className="text-muted-foreground text-[10px]">
                        {item.mime_type ?? "application/octet-stream"}
                      </div>
                    </TableCell>
                    <TableCell className="font-mono text-xs">
                      {item.file_size_bytes} B
                    </TableCell>
                    <TableCell className="max-w-[190px] font-mono text-[11px]">
                      <div className="flex items-center gap-1.5">
                        <span className="truncate">{item.sha256_hash}</span>
                        <button
                          type="button"
                          title="Copy SHA-256"
                          onClick={() => copyHash(item.sha256_hash)}
                          className="text-muted-foreground hover:text-foreground shrink-0"
                        >
                          <Copy className="size-3" />
                        </button>
                      </div>
                    </TableCell>
                    <TableCell>
                      <Badge
                        variant={
                          item.integrity_status === "verified"
                            ? "success"
                            : item.integrity_status === "mismatch"
                              ? "destructive"
                              : "warning"
                        }
                        className="gap-1 font-mono text-[10px] uppercase"
                      >
                        {item.integrity_status === "verified" ? (
                          <CheckCircle2 className="size-3" />
                        ) : (
                          <ShieldAlert className="size-3" />
                        )}
                        {item.integrity_status}
                      </Badge>
                    </TableCell>
                    <TableCell className="text-muted-foreground font-mono text-[11px]">
                      {new Date(item.collection_timestamp).toLocaleString()}
                    </TableCell>
                    <TableCell className="text-right">
                      <div className="flex flex-wrap justify-end gap-1.5">
                        {canWrite && (
                          <Button
                            size="xs"
                            variant="outline"
                            disabled={busyId === item.id}
                            onClick={() => void handleVerify(item.id)}
                          >
                            <RefreshCw className="size-3" />
                            Verify
                          </Button>
                        )}
                        <Button
                          size="xs"
                          variant="outline"
                          disabled={busyId === item.id}
                          onClick={() => void handleSignedUrl(item)}
                        >
                          <Link2 className="size-3" />
                          Signed URL
                        </Button>
                        <Button asChild size="xs">
                          <Link href={`/dashboard/evidence/${item.id}`}>
                            <Eye className="size-3" />
                            Details
                          </Link>
                        </Button>
                      </div>
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </div>
        </CardContent>
      </Card>

      {/* Upload Dialog */}
      <Dialog open={uploadOpen} onOpenChange={setUploadOpen}>
        <DialogContent className="max-w-lg">
          <DialogHeader>
            <DialogTitle className="font-heading text-base">
              Upload Evidence Artifact
            </DialogTitle>
            <DialogDescription className="text-xs">
              Files are hashed on the backend (SHA-256), assigned randomized private
              storage paths, and logged in append-only chain of custody.
            </DialogDescription>
          </DialogHeader>
          <div className="space-y-3">
            <div className="space-y-1">
              <label className="text-xs font-medium">Forensic Case</label>
              <select
                value={selectedCaseId}
                onChange={(e) => setSelectedCaseId(e.target.value)}
                className="border-input bg-background h-9 w-full rounded-md border px-2.5 text-xs"
              >
                {cases.map((c) => (
                  <option key={c.id} value={c.id}>
                    {c.case_number} — {c.title}
                  </option>
                ))}
              </select>
            </div>

            <div className="space-y-1">
              <label className="text-xs font-medium">Permitted File</label>
              <Input
                type="file"
                onChange={(e) => setUploadFile(e.target.files?.[0] ?? null)}
                className="text-xs"
              />
            </div>

            <div className="space-y-1">
              <label className="text-xs font-medium">Category</label>
              <select
                value={uploadCategory}
                onChange={(e) => setUploadCategory(e.target.value)}
                className="border-input bg-background h-9 w-full rounded-md border px-2.5 text-xs"
              >
                <option value="log_archive">Log Archive</option>
                <option value="network_capture">Network Capture</option>
                <option value="volatile_memory">Volatile Memory</option>
                <option value="disk_artifact">Disk Artifact</option>
                <option value="host_artifact">Host Artifact</option>
                <option value="security_report">Security Report</option>
                <option value="document">Document</option>
              </select>
            </div>

            <div className="space-y-1">
              <label className="text-xs font-medium">
                Initial Chain-of-Custody Notes
              </label>
              <Input
                value={uploadNotes}
                onChange={(e) => setUploadNotes(e.target.value)}
                placeholder="Acquisition method, host identifier, or seal notes..."
              />
            </div>

            <div className="flex justify-end gap-2 pt-2">
              <Button variant="outline" size="sm" onClick={() => setUploadOpen(false)}>
                Cancel
              </Button>
              <Button
                size="sm"
                disabled={uploading || !uploadFile}
                onClick={() => void handleUpload()}
              >
                {uploading ? "Preserving..." : "Upload & Compute SHA-256"}
              </Button>
            </div>
          </div>
        </DialogContent>
      </Dialog>
    </div>
  );
}
