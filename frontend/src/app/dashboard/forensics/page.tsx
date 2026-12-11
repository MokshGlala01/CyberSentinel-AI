"use client";

import Link from "next/link";
import { useRouter } from "next/navigation";
import { useCallback, useEffect, useMemo, useState } from "react";
import {
  ArrowRight,
  CheckCircle2,
  FileSearch,
  FlaskConical,
  FolderLock,
  Plus,
  Search,
  ShieldAlert,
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
import { PHASE5_DEMO_INCIDENTS } from "@/data/phase5-demo-data";
import {
  ACADEMIC_PROTOTYPE_DISCLAIMER,
  PHASE6_DEMO_CASES,
} from "@/data/phase6-demo-data";
import {
  createForensicCaseApi,
  fetchForensicCasesApi,
  fetchIncidentsApi,
  fetchOrganizationMembers,
  type ForensicCaseRecord,
  type IncidentRecord,
  type OrganizationMemberRecord,
} from "@/lib/api";

const CASE_STATUS_VARIANT: Record<
  string,
  "destructive" | "warning" | "default" | "purple" | "success" | "outline"
> = {
  open: "default",
  in_analysis: "purple",
  verified: "success",
  reported: "warning",
  closed: "outline",
};

export default function ForensicsPage() {
  const router = useRouter();
  const { accessToken, activeOrgId, activeRole, isDemoMode } = useAuth();

  const [cases, setCases] = useState<ForensicCaseRecord[]>(PHASE6_DEMO_CASES);
  const [incidents, setIncidents] = useState<IncidentRecord[]>(PHASE5_DEMO_INCIDENTS);
  const [members, setMembers] = useState<OrganizationMemberRecord[]>([]);
  const [loading, setLoading] = useState(false);

  const [query, setQuery] = useState("");
  const [statusFilter, setStatusFilter] = useState("all");

  const [createOpen, setCreateOpen] = useState(false);
  const [selectedIncidentId, setSelectedIncidentId] = useState(
    PHASE5_DEMO_INCIDENTS[0]?.id ?? ""
  );
  const [title, setTitle] = useState("");
  const [investigator, setInvestigator] = useState("SOC Analyst");
  const [priority, setPriority] = useState<"low" | "medium" | "high" | "critical">(
    "high"
  );
  const [summary, setSummary] = useState("");
  const [creating, setCreating] = useState(false);

  const canWrite =
    isDemoMode ||
    (Boolean(accessToken) &&
      (activeRole === "administrator" || activeRole === "soc_analyst"));

  const loadForensics = useCallback(async () => {
    if (isDemoMode || !accessToken) return;
    setLoading(true);
    const [casesRes, incRes, memRes] = await Promise.all([
      fetchForensicCasesApi(accessToken, activeOrgId),
      fetchIncidentsApi(accessToken, {}, activeOrgId),
      fetchOrganizationMembers(accessToken, activeOrgId),
    ]);
    if (casesRes.ok && casesRes.data) setCases(casesRes.data);
    if (incRes.ok && incRes.data) {
      setIncidents(incRes.data);
      if (incRes.data[0]) setSelectedIncidentId(incRes.data[0].id);
    }
    if (memRes.ok && memRes.data) {
      setMembers(memRes.data);
      const preferred =
        memRes.data.find((m) => m.role === "soc_analyst") ?? memRes.data[0];
      if (preferred) setInvestigator(preferred.user_id);
    }
    setLoading(false);
  }, [accessToken, activeOrgId, isDemoMode]);

  useEffect(() => {
    const id = requestAnimationFrame(() => {
      void loadForensics();
    });
    return () => cancelAnimationFrame(id);
  }, [loadForensics]);

  const filteredCases = useMemo(() => {
    return cases.filter((c) => {
      if (statusFilter !== "all" && c.status !== statusFilter) return false;
      if (query.trim()) {
        const needle = query.trim().toLowerCase();
        return (
          c.case_number.toLowerCase().includes(needle) ||
          c.title.toLowerCase().includes(needle) ||
          (c.incident_case_number ?? "").toLowerCase().includes(needle)
        );
      }
      return true;
    });
  }, [cases, query, statusFilter]);

  const stats = useMemo(() => {
    const totalCases = cases.length;
    const totalArtifacts = cases.reduce((acc, c) => acc + c.evidence_count, 0);
    const verifiedArtifacts = cases.reduce(
      (acc, c) => acc + c.verified_evidence_count,
      0
    );
    const mismatches = cases.reduce((acc, c) => acc + c.mismatch_evidence_count, 0);
    return { totalCases, totalArtifacts, verifiedArtifacts, mismatches };
  }, [cases]);

  const handleCreateCase = async () => {
    if (!selectedIncidentId || title.trim().length < 3) {
      toast.error(
        "Please select a linked incident and enter a title (min 3 characters)."
      );
      return;
    }
    setCreating(true);

    if (isDemoMode || !accessToken) {
      const linked = incidents.find((i) => i.id === selectedIncidentId);
      const created: ForensicCaseRecord = {
        id: `fc-demo-${Date.now()}`,
        organization_id: "11111111-1111-4111-8111-111111111111",
        incident_id: selectedIncidentId,
        incident_case_number: linked?.case_number ?? "INC-2026-0041",
        incident_title: linked?.title ?? "Incident",
        case_number: `FOR-2026-${String(cases.length + 3).padStart(4, "0")}`,
        title: title.trim(),
        summary: summary.trim() || null,
        priority,
        status: "open",
        lead_examiner_id: "demo",
        lead_examiner_name: investigator || "SOC Analyst",
        evidence_count: 0,
        verified_evidence_count: 0,
        mismatch_evidence_count: 0,
        created_at: new Date().toISOString(),
        updated_at: new Date().toISOString(),
      };
      setCases((prev) => [created, ...prev]);
      setCreating(false);
      setCreateOpen(false);
      setTitle("");
      setSummary("");
      toast.success(`Created forensic case ${created.case_number} (Demo Mode)`);
      return;
    }

    const res = await createForensicCaseApi(
      accessToken,
      {
        incident_id: selectedIncidentId,
        title: title.trim(),
        summary: summary.trim() || undefined,
        priority,
        lead_examiner_id: members.some((m) => m.user_id === investigator)
          ? investigator
          : undefined,
      },
      activeOrgId
    );
    setCreating(false);
    if (!res.ok || !res.data) {
      toast.error(res.error ?? "Failed to create forensic case");
      return;
    }
    toast.success(`Created forensic case ${res.data.case_number}`);
    setCreateOpen(false);
    setTitle("");
    setSummary("");
    router.push(`/dashboard/forensics/${res.data.id}`);
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col justify-between gap-4 sm:flex-row sm:items-center">
        <div>
          <h2 className="font-heading text-xl font-bold">
            Digital Forensics Investigations
          </h2>
          <p className="text-muted-foreground text-xs">
            Incident-linked forensic cases, SHA-256 verified artifacts, hash-chained
            custody ledgers, timeline reconstruction, and ReportLab PDF exports.
          </p>
        </div>

        <div className="flex flex-wrap gap-2">
          <Button asChild size="sm" variant="outline">
            <Link href="/dashboard/evidence">
              <FolderLock className="size-3.5" />
              Evidence Vault
            </Link>
          </Button>
          {canWrite && (
            <Button size="sm" onClick={() => setCreateOpen(true)}>
              <Plus className="size-3.5" />
              Create Forensic Case
            </Button>
          )}
        </div>
      </div>

      {/* Academic Prototype Legal Notice */}
      <div className="flex items-start gap-2.5 rounded-lg border border-amber-500/30 bg-amber-500/10 px-3 py-2.5 text-xs text-amber-300">
        <FlaskConical className="mt-0.5 size-4 shrink-0 text-amber-400" />
        <span>
          {ACADEMIC_PROTOTYPE_DISCLAIMER}{" "}
          {(isDemoMode || !accessToken) &&
            "(Currently viewing interactive Demo Mode dataset.)"}
        </span>
      </div>

      {/* KPI Cards */}
      <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
        <Card className="glass-panel">
          <CardHeader className="pb-2">
            <CardDescription className="text-xs">Forensic Cases</CardDescription>
            <CardTitle className="font-heading text-2xl">{stats.totalCases}</CardTitle>
          </CardHeader>
        </Card>
        <Card className="glass-panel">
          <CardHeader className="pb-2">
            <CardDescription className="text-xs">Preserved Artifacts</CardDescription>
            <CardTitle className="font-heading text-2xl text-[#00D9FF]">
              {stats.totalArtifacts}
            </CardTitle>
          </CardHeader>
        </Card>
        <Card className="glass-panel">
          <CardHeader className="pb-2">
            <CardDescription className="text-xs">SHA-256 Verified</CardDescription>
            <CardTitle className="font-heading text-2xl text-[#22C55E]">
              {stats.verifiedArtifacts}
            </CardTitle>
          </CardHeader>
        </Card>
        <Card className="glass-panel">
          <CardHeader className="pb-2">
            <CardDescription className="text-xs">Tamper Mismatches</CardDescription>
            <CardTitle
              className={`font-heading text-2xl ${
                stats.mismatches > 0 ? "text-[#EF4444]" : "text-slate-400"
              }`}
            >
              {stats.mismatches}
            </CardTitle>
          </CardHeader>
        </Card>
      </div>

      {/* Cases Table */}
      <Card className="glass-panel">
        <CardHeader className="flex flex-col gap-3 lg:flex-row lg:items-center lg:justify-between">
          <CardTitle className="flex items-center gap-2 text-base">
            <FileSearch className="size-4 text-[#00D9FF]" />
            Forensic Investigation Cases ({filteredCases.length})
          </CardTitle>
          <div className="flex flex-wrap gap-2">
            <div className="relative min-w-[220px]">
              <Search className="text-muted-foreground absolute top-2.5 left-2.5 size-4" />
              <Input
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder="Search FOR-#, title, INC-#..."
                className="h-9 pl-8 text-xs"
              />
            </div>
            <select
              aria-label="Filter cases by status"
              value={statusFilter}
              onChange={(e) => setStatusFilter(e.target.value)}
              className="border-input bg-background h-9 rounded-md border px-2.5 text-xs"
            >
              <option value="all">All Statuses</option>
              <option value="open">Open</option>
              <option value="in_analysis">In Analysis</option>
              <option value="verified">Verified</option>
              <option value="reported">Reported</option>
              <option value="closed">Closed</option>
            </select>
          </div>
        </CardHeader>

        <CardContent>
          <div className="overflow-x-auto">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Forensic Case</TableHead>
                  <TableHead>Title &amp; Summary</TableHead>
                  <TableHead>Related Incident</TableHead>
                  <TableHead>Priority</TableHead>
                  <TableHead>Status</TableHead>
                  <TableHead>Evidence / Integrity</TableHead>
                  <TableHead>Investigator</TableHead>
                  <TableHead className="text-right">Workspace</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {loading && (
                  <TableRow>
                    <TableCell
                      colSpan={8}
                      className="text-muted-foreground py-8 text-center text-xs"
                    >
                      Loading forensic investigation cases...
                    </TableCell>
                  </TableRow>
                )}
                {!loading && filteredCases.length === 0 && (
                  <TableRow>
                    <TableCell
                      colSpan={8}
                      className="text-muted-foreground py-8 text-center text-xs"
                    >
                      No forensic investigation cases match the active filter.
                    </TableCell>
                  </TableRow>
                )}
                {filteredCases.map((fc) => (
                  <TableRow key={fc.id}>
                    <TableCell className="text-primary font-mono text-xs font-semibold">
                      {fc.case_number}
                    </TableCell>
                    <TableCell className="max-w-sm min-w-[230px] whitespace-normal">
                      <div className="text-xs font-medium">{fc.title}</div>
                      {fc.summary && (
                        <div className="text-muted-foreground line-clamp-1 text-[11px]">
                          {fc.summary}
                        </div>
                      )}
                    </TableCell>
                    <TableCell className="font-mono text-xs">
                      <Link
                        href={`/dashboard/incidents/${fc.incident_id}`}
                        className="text-[#00D9FF] hover:underline"
                      >
                        {fc.incident_case_number ?? fc.incident_id.slice(0, 8)}
                      </Link>
                    </TableCell>
                    <TableCell>
                      <SeverityBadge severity={fc.priority ?? "high"} />
                    </TableCell>
                    <TableCell>
                      <Badge
                        variant={CASE_STATUS_VARIANT[fc.status] ?? "outline"}
                        className="font-mono text-[10px] uppercase"
                      >
                        {fc.status.replace("_", " ")}
                      </Badge>
                    </TableCell>
                    <TableCell className="text-xs">
                      <div className="flex flex-wrap items-center gap-1.5 font-mono">
                        <Badge variant="outline">{fc.evidence_count} files</Badge>
                        {fc.verified_evidence_count > 0 && (
                          <Badge variant="success" className="gap-1">
                            <CheckCircle2 className="size-3" />
                            {fc.verified_evidence_count}
                          </Badge>
                        )}
                        {fc.mismatch_evidence_count > 0 && (
                          <Badge variant="destructive" className="gap-1">
                            <ShieldAlert className="size-3" />
                            {fc.mismatch_evidence_count} MISMATCH
                          </Badge>
                        )}
                      </div>
                    </TableCell>
                    <TableCell className="text-xs">
                      {fc.lead_examiner_name ?? "Unassigned"}
                    </TableCell>
                    <TableCell className="text-right">
                      <Button asChild size="xs" variant="outline">
                        <Link href={`/dashboard/forensics/${fc.id}`}>
                          Open Case
                          <ArrowRight className="size-3" />
                        </Link>
                      </Button>
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </div>
        </CardContent>
      </Card>

      {/* Create Forensic Case Dialog */}
      <Dialog open={createOpen} onOpenChange={setCreateOpen}>
        <DialogContent className="max-w-lg">
          <DialogHeader>
            <DialogTitle className="font-heading text-base">
              Create Forensic Investigation Case
            </DialogTitle>
            <DialogDescription className="text-xs">
              Associate a digital forensics examination with a tracked security incident.
            </DialogDescription>
          </DialogHeader>

          <div className="space-y-3">
            <div className="space-y-1">
              <label className="text-xs font-medium">Case Title</label>
              <Input
                value={title}
                onChange={(e) => setTitle(e.target.value)}
                placeholder="e.g., Suspicious authentication investigation"
              />
            </div>

            <div className="space-y-1">
              <label className="text-xs font-medium">Related Incident</label>
              <select
                aria-label="Related incident"
                value={selectedIncidentId}
                onChange={(e) => setSelectedIncidentId(e.target.value)}
                className="border-input bg-background h-9 w-full rounded-md border px-2.5 text-xs"
              >
                {incidents.map((inc) => (
                  <option key={inc.id} value={inc.id}>
                    {inc.case_number} — {inc.title}
                  </option>
                ))}
              </select>
            </div>

            <div className="grid grid-cols-2 gap-3">
              <div className="space-y-1">
                <label className="text-xs font-medium">Investigator</label>
                {members.length > 0 ? (
                  <select
                    aria-label="Investigator"
                    value={investigator}
                    onChange={(e) => setInvestigator(e.target.value)}
                    className="border-input bg-background h-9 w-full rounded-md border px-2.5 text-xs"
                  >
                    {members.map((m) => (
                      <option key={m.user_id} value={m.user_id}>
                        {m.full_name || m.email} ({m.role})
                      </option>
                    ))}
                  </select>
                ) : (
                  <select
                    aria-label="Investigator"
                    value={investigator}
                    onChange={(e) => setInvestigator(e.target.value)}
                    className="border-input bg-background h-9 w-full rounded-md border px-2.5 text-xs"
                  >
                    <option value="SOC Analyst">SOC Analyst</option>
                    <option value="Lead Forensic Examiner">Lead Forensic Examiner</option>
                    <option value="SOC Administrator">SOC Administrator</option>
                  </select>
                )}
              </div>

              <div className="space-y-1">
                <label className="text-xs font-medium">Priority</label>
                <select
                  aria-label="Priority"
                  value={priority}
                  onChange={(e) =>
                    setPriority(e.target.value as "low" | "medium" | "high" | "critical")
                  }
                  className="border-input bg-background h-9 w-full rounded-md border px-2.5 text-xs"
                >
                  <option value="critical">Critical</option>
                  <option value="high">High</option>
                  <option value="medium">Medium</option>
                  <option value="low">Low</option>
                </select>
              </div>
            </div>

            <div className="space-y-1">
              <label className="text-xs font-medium">Description</label>
              <textarea
                rows={3}
                value={summary}
                onChange={(e) => setSummary(e.target.value)}
                placeholder="Investigation of synthetic failed authentication events..."
                className="border-input bg-background w-full rounded-md border p-2 text-xs"
              />
            </div>

            <div className="flex justify-end gap-2 pt-2">
              <Button variant="outline" size="sm" onClick={() => setCreateOpen(false)}>
                Cancel
              </Button>
              <Button
                size="sm"
                disabled={creating}
                onClick={() => void handleCreateCase()}
              >
                {creating ? "Creating..." : "Create Forensic Case"}
              </Button>
            </div>
          </div>
        </DialogContent>
      </Dialog>
    </div>
  );
}
