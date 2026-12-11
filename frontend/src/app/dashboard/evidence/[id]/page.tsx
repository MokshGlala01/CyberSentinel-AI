"use client";

import Link from "next/link";
import { useParams } from "next/navigation";
import { Suspense, useCallback, useEffect, useState } from "react";
import {
  ArrowLeft,
  CheckCircle2,
  Copy,
  History,
  Link2,
  Plus,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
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
  buildDemoEvidenceDetail,
} from "@/data/phase6-demo-data";
import {
  appendCustodyTransferApi,
  fetchEvidenceDetailApi,
  issueEvidenceSignedUrlApi,
  verifyEvidenceIntegrityApi,
  type EvidenceDetailRecord,
  type EvidenceVerificationResult,
} from "@/lib/api";

function EvidenceDetailContent() {
  const params = useParams<{ id: string }>();
  const evidenceId = params?.id ?? "";
  const { accessToken, activeOrgId, activeRole, isDemoMode } = useAuth();

  const [detail, setDetail] = useState<EvidenceDetailRecord | null>(() =>
    buildDemoEvidenceDetail(evidenceId)
  );
  const [verification, setVerification] = useState<EvidenceVerificationResult | null>(
    null
  );
  const [custodyAction, setCustodyAction] = useState("transferred");
  const [custodyNotes, setCustodyNotes] = useState("");
  const [busy, setBusy] = useState(false);

  const canWrite =
    isDemoMode ||
    (Boolean(accessToken) &&
      (activeRole === "administrator" || activeRole === "soc_analyst"));

  const loadDetail = useCallback(async () => {
    if (!evidenceId) return;
    if (isDemoMode || !accessToken) {
      setDetail(buildDemoEvidenceDetail(evidenceId));
      return;
    }
    const res = await fetchEvidenceDetailApi(accessToken, evidenceId, activeOrgId);
    if (!res.ok || !res.data) {
      toast.error(res.error ?? "Failed to load evidence detail");
      return;
    }
    setDetail(res.data);
  }, [accessToken, activeOrgId, evidenceId, isDemoMode]);

  useEffect(() => {
    const id = requestAnimationFrame(() => {
      void loadDetail();
    });
    return () => cancelAnimationFrame(id);
  }, [loadDetail]);

  const handleVerifyIntegrity = async () => {
    if (!detail) return;
    setBusy(true);
    if (isDemoMode || !accessToken) {
      const now = new Date().toISOString();
      setVerification({
        evidence_id: detail.id,
        original_filename: detail.original_filename,
        integrity_status: "verified",
        hash_matched: true,
        custody_chain_valid: true,
        expected_sha256: detail.sha256_hash,
        recomputed_sha256: detail.sha256_hash,
        custody_chain_issues: [],
        verified_at: now,
        message: "Demo Mode: Recomputed SHA-256 matches baseline & custody links intact.",
      });
      setBusy(false);
      toast.success("Evidence integrity verified cleanly (Demo Mode)");
      return;
    }

    const res = await verifyEvidenceIntegrityApi(accessToken, detail.id, activeOrgId);
    setBusy(false);
    if (!res.ok || !res.data) {
      toast.error(res.error ?? "Integrity check failed");
      return;
    }
    setVerification(res.data);
    if (res.data.integrity_status === "verified") {
      toast.success(res.data.message);
    } else {
      toast.error(res.data.message);
    }
    await loadDetail();
  };

  const handleAppendCustody = async () => {
    if (!detail || custodyNotes.trim().length < 2) {
      toast.error("Please enter chain-of-custody notes (min 2 characters).");
      return;
    }
    setBusy(true);
    if (isDemoMode || !accessToken) {
      const now = new Date().toISOString();
      const prevHash =
        detail.chain_of_custody[detail.chain_of_custody.length - 1]?.current_hash ??
        "0".repeat(64);
      const fakeCurr = Array.from(crypto.getRandomValues(new Uint8Array(32)))
        .map((b) => b.toString(16).padStart(2, "0"))
        .join("");
      setDetail((prev) =>
        prev
          ? {
              ...prev,
              chain_of_custody: [
                ...prev.chain_of_custody,
                {
                  id: `coc-${Date.now()}`,
                  evidence_file_id: prev.id,
                  actor_id: "demo",
                  actor_name: "SOC Examiner (Demo)",
                  action: custodyAction,
                  notes: custodyNotes.trim(),
                  previous_hash: prevHash,
                  current_hash: fakeCurr,
                  recorded_at: now,
                },
              ],
            }
          : prev
      );
      setCustodyNotes("");
      setBusy(false);
      toast.success("Appended deterministic custody link (Demo Mode)");
      return;
    }

    const res = await appendCustodyTransferApi(
      accessToken,
      detail.id,
      { action: custodyAction, notes: custodyNotes.trim() },
      activeOrgId
    );
    setBusy(false);
    if (!res.ok) {
      toast.error(res.error ?? "Failed to append custody record");
      return;
    }
    setCustodyNotes("");
    toast.success("Appended immutable chain-of-custody record");
    await loadDetail();
  };

  const handleSignedUrl = async () => {
    if (!detail) return;
    if (isDemoMode || !accessToken) {
      toast.info("Expiring signed download URL preview (Demo Mode)");
      return;
    }
    const res = await issueEvidenceSignedUrlApi(accessToken, detail.id, activeOrgId);
    if (!res.ok || !res.data) {
      toast.error(res.error ?? "Unable to issue signed URL");
      return;
    }
    toast.success(`Issued ${res.data.expires_in_seconds}s signed URL`, {
      description: res.data.scoped_path,
    });
    await loadDetail();
  };

  if (!detail) return null;

  return (
    <div className="space-y-6">
      <div className="flex flex-col justify-between gap-4 lg:flex-row lg:items-start">
        <div className="space-y-2">
          <Button asChild size="xs" variant="ghost" className="px-0">
            <Link href="/dashboard/evidence">
              <ArrowLeft className="size-3.5" />
              Back to Evidence Vault
            </Link>
          </Button>
          <div className="flex flex-wrap items-center gap-2">
            <Badge
              variant={
                detail.integrity_status === "verified"
                  ? "success"
                  : detail.integrity_status === "mismatch"
                    ? "destructive"
                    : "warning"
              }
              className="gap-1 font-mono text-[10px] uppercase"
            >
              {detail.integrity_status === "verified" ? (
                <CheckCircle2 className="size-3" />
              ) : (
                <ShieldAlert className="size-3" />
              )}
              Integrity: {detail.integrity_status}
            </Badge>
            <Badge
              variant={detail.custody_chain_valid ? "success" : "destructive"}
              className="font-mono text-[10px]"
            >
              Custody Chain: {detail.custody_chain_valid ? "INTACT" : "TAMPER DETECTED"}
            </Badge>
          </div>
          <h2 className="font-heading text-xl font-bold">{detail.original_filename}</h2>
          <p className="text-muted-foreground font-mono text-xs">
            Evidence ID: {detail.id}
          </p>
        </div>

        <div className="flex flex-wrap gap-2">
          <Button size="sm" variant="outline" onClick={() => void handleSignedUrl()}>
            <Link2 className="size-3.5" />
            Expiring Signed URL
          </Button>
          {canWrite && (
            <Button
              size="sm"
              disabled={busy}
              onClick={() => void handleVerifyIntegrity()}
            >
              <RefreshCw className="size-3.5" />
              Verify SHA-256 &amp; Custody
            </Button>
          )}
        </div>
      </div>

      {/* Evidence Details & SHA-256 Verification Panel */}
      <div className="grid gap-4 lg:grid-cols-2">
        <Card className="glass-panel">
          <CardHeader>
            <CardTitle className="text-base">
              Evidence Metadata &amp; Storage Isolation
            </CardTitle>
            <CardDescription className="text-xs">
              {ACADEMIC_PROTOTYPE_DISCLAIMER}
            </CardDescription>
          </CardHeader>
          <CardContent className="grid grid-cols-2 gap-3 text-xs">
            <div>
              <div className="text-muted-foreground">Forensic Case ID</div>
              <div className="font-mono">
                {detail.case_id ? (
                  <Link
                    href={`/dashboard/forensics/${detail.case_id}`}
                    className="text-[#00D9FF] hover:underline"
                  >
                    {detail.case_id.slice(0, 13)}...
                  </Link>
                ) : (
                  "—"
                )}
              </div>
            </div>
            <div>
              <div className="text-muted-foreground">Linked Incident ID</div>
              <div className="font-mono">
                <Link
                  href={`/dashboard/incidents/${detail.incident_id}`}
                  className="text-[#00D9FF] hover:underline"
                >
                  {detail.incident_id.slice(0, 13)}...
                </Link>
              </div>
            </div>
            <div>
              <div className="text-muted-foreground">File Type &amp; MIME</div>
              <div className="font-mono">
                {detail.artifact_type} ({detail.mime_type ?? "unknown"})
              </div>
            </div>
            <div>
              <div className="text-muted-foreground">File Size</div>
              <div className="font-mono">{detail.file_size_bytes} bytes</div>
            </div>
            <div>
              <div className="text-muted-foreground">Uploaded By</div>
              <div>{detail.uploaded_by_name ?? detail.uploaded_by ?? "—"}</div>
            </div>
            <div>
              <div className="text-muted-foreground">Collection UTC</div>
              <div className="font-mono">
                {new Date(detail.collection_timestamp).toLocaleString()}
              </div>
            </div>
            <div className="col-span-2">
              <div className="text-muted-foreground">Randomized Storage Location</div>
              <div className="bg-muted/40 mt-1 rounded border px-2.5 py-1.5 font-mono text-[11px] break-all">
                {detail.storage_location}
              </div>
            </div>
          </CardContent>
        </Card>

        {/* SHA-256 Verification Panel */}
        <Card className="glass-panel">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <ShieldCheck className="size-4 text-[#00D9FF]" />
              SHA-256 Cryptographic Verification Panel
            </CardTitle>
            <CardDescription className="text-xs">
              Recomputes digest directly from private storage bytes and checks custody
              hash links.
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-3 text-xs">
            <div>
              <div className="text-muted-foreground flex items-center justify-between">
                <span>Recorded SHA-256 Baseline</span>
                <button
                  type="button"
                  onClick={() => {
                    void navigator.clipboard?.writeText(detail.sha256_hash);
                    toast.success("Copied SHA-256 baseline");
                  }}
                  className="text-primary flex items-center gap-1 text-[11px]"
                >
                  <Copy className="size-3" />
                  Copy
                </button>
              </div>
              <div className="bg-muted/40 mt-1 rounded border px-2.5 py-2 font-mono text-[11px] break-all text-[#00D9FF]">
                {detail.sha256_hash}
              </div>
            </div>

            {verification && (
              <div
                className={`rounded-lg border p-3 ${
                  verification.integrity_status === "verified"
                    ? "border-emerald-500/40 bg-emerald-500/10 text-emerald-300"
                    : "border-red-500/40 bg-red-500/10 text-red-300"
                }`}
              >
                <div className="font-semibold">{verification.message}</div>
                {verification.recomputed_sha256 && (
                  <div className="mt-1 font-mono text-[10px] break-all">
                    Recomputed: {verification.recomputed_sha256}
                  </div>
                )}
              </div>
            )}

            {detail.custody_chain_issues.length > 0 && (
              <div className="rounded-lg border border-red-500/40 bg-red-500/10 p-3 text-xs text-red-300">
                <div className="font-semibold">Chain-of-Custody Integrity Issues:</div>
                <ul className="mt-1 list-disc pl-4 font-mono text-[11px]">
                  {detail.custody_chain_issues.map((iss) => (
                    <li key={iss}>{iss}</li>
                  ))}
                </ul>
              </div>
            )}

            <div>
              <div className="text-muted-foreground mb-1">
                Extracted File Metadata (Non-Executing Inspection)
              </div>
              <pre className="bg-muted/30 max-h-32 overflow-auto rounded border p-2 font-mono text-[10px]">
                {JSON.stringify(detail.metadata, null, 2)}
              </pre>
            </div>
          </CardContent>
        </Card>
      </div>

      {/* Append-Only Chain of Custody Timeline */}
      <Card className="glass-panel">
        <CardHeader className="flex flex-col justify-between gap-3 lg:flex-row lg:items-center">
          <div>
            <CardTitle className="text-base">
              Append-Only Chain of Custody ({detail.chain_of_custody.length})
            </CardTitle>
            <CardDescription className="text-xs">
              Deterministic SHA-256 hash chaining (`previous_hash` &rarr; `current_hash`)
              protects custody continuity against silent alteration.
            </CardDescription>
          </div>
          {canWrite && (
            <div className="flex flex-wrap gap-2">
              <select
                aria-label="Custody action"
                value={custodyAction}
                onChange={(e) => setCustodyAction(e.target.value)}
                className="border-input bg-background h-8 rounded-md border px-2 text-xs"
              >
                <option value="transferred">Transferred</option>
                <option value="verified">Verified</option>
                <option value="archived">Archived</option>
                <option value="collected">Collected</option>
              </select>
              <Input
                value={custodyNotes}
                onChange={(e) => setCustodyNotes(e.target.value)}
                placeholder="Custody handoff or review note..."
                className="h-8 w-56 text-xs"
              />
              <Button
                size="xs"
                disabled={busy}
                onClick={() => void handleAppendCustody()}
              >
                <Plus className="size-3" />
                Append Link
              </Button>
            </div>
          )}
        </CardHeader>
        <CardContent className="space-y-3">
          {detail.chain_of_custody.map((link, idx) => (
            <div
              key={link.id}
              className="border-border/70 relative rounded-lg border p-3 text-xs"
            >
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex flex-wrap items-center gap-2">
                  <Badge variant="purple" className="font-mono text-[10px]">
                    Link #{idx + 1}
                  </Badge>
                  <Badge variant="outline" className="font-mono text-[10px] uppercase">
                    {link.action}
                  </Badge>
                  <span className="font-semibold">{link.actor_name ?? "System"}</span>
                </div>
                <span className="text-muted-foreground font-mono text-[11px]">
                  {new Date(link.recorded_at).toLocaleString()}
                </span>
              </div>
              {link.notes && <p className="mt-1.5">{link.notes}</p>}
              <div className="text-muted-foreground mt-2 grid gap-1 font-mono text-[10px] sm:grid-cols-2">
                <div className="truncate">Prev Hash: {link.previous_hash}</div>
                <div className="truncate text-[#00D9FF]">
                  Curr Hash: {link.current_hash}
                </div>
              </div>
            </div>
          ))}
        </CardContent>
      </Card>

      {/* Evidence Access History */}
      <Card className="glass-panel">
        <CardHeader>
          <CardTitle className="flex items-center gap-2 text-base">
            <History className="size-4 text-[#00D9FF]" />
            Evidence Access History ({detail.access_history.length})
          </CardTitle>
        </CardHeader>
        <CardContent>
          <div className="overflow-x-auto">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Timestamp</TableHead>
                  <TableHead>Actor</TableHead>
                  <TableHead>Access Type</TableHead>
                  <TableHead>Source IP</TableHead>
                  <TableHead>Details</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {detail.access_history.map((acc) => (
                  <TableRow key={acc.id}>
                    <TableCell className="font-mono text-[11px]">
                      {new Date(acc.accessed_at).toLocaleString()}
                    </TableCell>
                    <TableCell className="text-xs">
                      {acc.actor_name ?? acc.actor_id ?? "System"}
                    </TableCell>
                    <TableCell>
                      <Badge variant="outline" className="font-mono text-[10px]">
                        {acc.access_type}
                      </Badge>
                    </TableCell>
                    <TableCell className="font-mono text-[11px]">
                      {acc.ip_address ?? "—"}
                    </TableCell>
                    <TableCell className="max-w-xs truncate font-mono text-[11px]">
                      {JSON.stringify(acc.details)}
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </div>
        </CardContent>
      </Card>
    </div>
  );
}

export default function EvidenceDetailPage() {
  return (
    <Suspense
      fallback={
        <div className="text-muted-foreground py-12 text-center text-sm">
          Loading evidence custody details...
        </div>
      }
    >
      <EvidenceDetailContent />
    </Suspense>
  );
}
