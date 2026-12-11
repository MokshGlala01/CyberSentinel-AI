"use client";

import Link from "next/link";
import { useParams } from "next/navigation";
import { Suspense, useCallback, useEffect, useState } from "react";
import {
  ArrowLeft,
  CheckCircle2,
  Clock,
  FileCheck2,
  FlaskConical,
  History,
  Link2,
  MessageSquarePlus,
  Pin,
  Play,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  UserCheck,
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
import type { SeverityLevel } from "@/data/demo-soc-data";
import {
  buildDemoIncidentDetail,
  LIFECYCLE_STAGES,
  PHASE5_DEMO_ALERTS,
  PHASE5_DEMO_PLAYBOOKS,
} from "@/data/phase5-demo-data";
import {
  addIncidentEvidenceApi,
  addIncidentNoteApi,
  approveContainmentApi,
  executePlaybookApi,
  fetchAlertsApi,
  fetchIncidentDetailApi,
  fetchOrganizationMembers,
  fetchPlaybooksApi,
  linkIncidentAlertsApi,
  updateIncidentApi,
  type AlertRecord,
  type IncidentDetailRecord,
  type IncidentLifecycleStatus,
  type OrganizationMemberRecord,
  type ResponsePlaybookRecord,
} from "@/lib/api";

function toSeverityLevel(sev: string): SeverityLevel {
  const s = sev.toLowerCase();
  if (s === "critical" || s === "high" || s === "medium" || s === "low" || s === "info") {
    return s;
  }
  return "info";
}

function IncidentDetailContent() {
  const params = useParams<{ id: string }>();
  const incidentId = params?.id ?? "";
  const { accessToken, activeOrgId, activeRole, isDemoMode } = useAuth();

  const [detail, setDetail] = useState<IncidentDetailRecord | null>(() =>
    buildDemoIncidentDetail(incidentId)
  );
  const [playbooks, setPlaybooks] =
    useState<ResponsePlaybookRecord[]>(PHASE5_DEMO_PLAYBOOKS);
  const [orgAlerts, setOrgAlerts] = useState<AlertRecord[]>(PHASE5_DEMO_ALERTS);
  const [members, setMembers] = useState<OrganizationMemberRecord[]>([]);
  const [loading, setLoading] = useState(false);

  // Forms state
  const [noteContent, setNoteContent] = useState("");
  const [notePinned, setNotePinned] = useState(false);
  const [linkAlertId, setLinkAlertId] = useState("");
  const [evidenceTitle, setEvidenceTitle] = useState("");
  const [evidenceType, setEvidenceType] = useState<
    | "pcap"
    | "memory_dump"
    | "disk_image"
    | "log_bundle"
    | "zap_report"
    | "event_ref"
    | "other"
  >("log_bundle");
  const [evidenceRef, setEvidenceRef] = useState("");
  const [evidenceHash, setEvidenceHash] = useState("");
  const [evidenceNotes, setEvidenceNotes] = useState("");

  const [playbookTarget, setPlaybookTarget] = useState("");
  const [playbookNotes, setPlaybookNotes] = useState("");
  const [approvalNotes, setApprovalNotes] = useState("");

  // PIR / Resolution form
  const [resSummary, setResSummary] = useState("");
  const [rootCause, setRootCause] = useState("");
  const [lessonsLearned, setLessonsLearned] = useState("");
  const [pirText, setPirText] = useState("");

  const [busy, setBusy] = useState(false);

  const canWrite =
    isDemoMode ||
    (Boolean(accessToken) &&
      (activeRole === "administrator" || activeRole === "soc_analyst"));

  const isAdmin = isDemoMode || activeRole === "administrator";

  const loadDetail = useCallback(async () => {
    if (!incidentId) return;
    if (isDemoMode || !accessToken) {
      const demo = buildDemoIncidentDetail(incidentId);
      setDetail(demo);
      if (demo) {
        setResSummary(demo.resolution_summary ?? "");
        setRootCause(demo.root_cause ?? "");
        setLessonsLearned(demo.lessons_learned ?? "");
        setPirText(demo.post_incident_review ?? "");
      }
      return;
    }

    setLoading(true);
    const [detRes, pbRes, alertsRes, membersRes] = await Promise.all([
      fetchIncidentDetailApi(accessToken, incidentId, activeOrgId),
      fetchPlaybooksApi(accessToken, activeOrgId),
      fetchAlertsApi(accessToken, {}, activeOrgId),
      fetchOrganizationMembers(accessToken, activeOrgId),
    ]);
    if (detRes.ok && detRes.data) {
      setDetail(detRes.data);
      setResSummary(detRes.data.resolution_summary ?? "");
      setRootCause(detRes.data.root_cause ?? "");
      setLessonsLearned(detRes.data.lessons_learned ?? "");
      setPirText(detRes.data.post_incident_review ?? "");
    } else {
      toast.error(detRes.error ?? "Failed to load incident");
    }
    if (pbRes.ok && pbRes.data) setPlaybooks(pbRes.data);
    if (alertsRes.ok && alertsRes.data) setOrgAlerts(alertsRes.data);
    if (membersRes.ok && membersRes.data) setMembers(membersRes.data);
    setLoading(false);
  }, [accessToken, activeOrgId, incidentId, isDemoMode]);

  useEffect(() => {
    const id = requestAnimationFrame(() => {
      void loadDetail();
    });
    return () => cancelAnimationFrame(id);
  }, [loadDetail]);

  const handleLifecycleUpdate = async (patch: {
    status?: IncidentLifecycleStatus;
    severity?: "low" | "medium" | "high" | "critical";
    assigned_to?: string | null;
    unassign?: boolean;
    resolution_summary?: string;
    post_incident_review?: string;
    root_cause?: string;
    lessons_learned?: string;
  }) => {
    if (!detail) return;
    setBusy(true);
    if (isDemoMode || !accessToken) {
      const now = new Date().toISOString();
      setDetail((prev) => {
        if (!prev) return prev;
        const nextStatus = patch.status ?? prev.status;
        const timelineAdd = patch.status
          ? [
              {
                id: `tl-${Date.now()}`,
                incident_id: prev.id,
                actor_id: "demo",
                actor_name: "SOC Analyst (Demo)",
                event_type: "STATUS_TRANSITION",
                description: `Transitioned lifecycle stage to '${nextStatus}'.`,
                metadata: { to_status: nextStatus },
                occurred_at: now,
              },
            ]
          : [];
        return {
          ...prev,
          status: nextStatus,
          severity: patch.severity ?? prev.severity,
          assigned_to: patch.unassign
            ? null
            : patch.assigned_to !== undefined
              ? patch.assigned_to
              : prev.assigned_to,
          assigned_to_name: patch.unassign
            ? null
            : patch.assigned_to
              ? "SOC Analyst (Demo)"
              : prev.assigned_to_name,
          resolution_summary: patch.resolution_summary ?? prev.resolution_summary,
          root_cause: patch.root_cause ?? prev.root_cause,
          lessons_learned: patch.lessons_learned ?? prev.lessons_learned,
          post_incident_review: patch.post_incident_review ?? prev.post_incident_review,
          timeline: [...prev.timeline, ...timelineAdd],
          updated_at: now,
        };
      });
      setBusy(false);
      toast.success("Updated incident workflow (Demo Mode)");
      return;
    }

    const res = await updateIncidentApi(accessToken, detail.id, patch, activeOrgId);
    setBusy(false);
    if (!res.ok) {
      toast.error(res.error ?? "Failed to update incident");
      return;
    }
    toast.success(
      patch.status
        ? `Incident moved to '${patch.status.replace("_", " ")}'`
        : "Incident updated"
    );
    await loadDetail();
  };

  const handleAddNote = async () => {
    if (!detail || !noteContent.trim()) return;
    setBusy(true);
    if (isDemoMode || !accessToken) {
      const now = new Date().toISOString();
      setDetail((prev) =>
        prev
          ? {
              ...prev,
              notes: [
                {
                  id: `note-${Date.now()}`,
                  incident_id: prev.id,
                  author_id: "demo",
                  author_name: "SOC Analyst (Demo)",
                  content: noteContent.trim(),
                  is_pinned: notePinned,
                  created_at: now,
                  updated_at: now,
                },
                ...prev.notes,
              ],
              timeline: [
                ...prev.timeline,
                {
                  id: `tl-${Date.now()}`,
                  incident_id: prev.id,
                  actor_id: "demo",
                  actor_name: "SOC Analyst (Demo)",
                  event_type: "NOTE_ADDED",
                  description: `Investigation note added: ${noteContent.trim()}`,
                  metadata: { is_pinned: notePinned },
                  occurred_at: now,
                },
              ],
            }
          : prev
      );
      setNoteContent("");
      setNotePinned(false);
      setBusy(false);
      toast.success("Added investigation note (Demo Mode)");
      return;
    }

    const res = await addIncidentNoteApi(
      accessToken,
      detail.id,
      { content: noteContent.trim(), is_pinned: notePinned },
      activeOrgId
    );
    setBusy(false);
    if (!res.ok) {
      toast.error(res.error ?? "Failed to add note");
      return;
    }
    setNoteContent("");
    setNotePinned(false);
    toast.success("Added investigation note");
    await loadDetail();
  };

  const handleAttachEvidence = async () => {
    if (!detail || !evidenceTitle.trim() || !evidenceRef.trim()) {
      toast.error("Evidence title and storage/event reference are required.");
      return;
    }
    setBusy(true);
    if (isDemoMode || !accessToken) {
      const now = new Date().toISOString();
      setDetail((prev) =>
        prev
          ? {
              ...prev,
              evidence_refs: [
                ...prev.evidence_refs,
                {
                  id: `evd-${Date.now()}`,
                  title: evidenceTitle.trim(),
                  artifact_type: evidenceType,
                  reference: evidenceRef.trim(),
                  sha256_hash: evidenceHash.trim() || null,
                  notes: evidenceNotes.trim() || null,
                  attached_at: now,
                },
              ],
            }
          : prev
      );
      setEvidenceTitle("");
      setEvidenceRef("");
      setEvidenceHash("");
      setEvidenceNotes("");
      setBusy(false);
      toast.success("Attached forensic evidence reference (Demo Mode)");
      return;
    }

    const res = await addIncidentEvidenceApi(
      accessToken,
      detail.id,
      {
        title: evidenceTitle.trim(),
        artifact_type: evidenceType,
        reference: evidenceRef.trim(),
        sha256_hash: evidenceHash.trim() || undefined,
        notes: evidenceNotes.trim() || undefined,
      },
      activeOrgId
    );
    setBusy(false);
    if (!res.ok) {
      toast.error(res.error ?? "Failed to attach evidence");
      return;
    }
    setEvidenceTitle("");
    setEvidenceRef("");
    setEvidenceHash("");
    setEvidenceNotes("");
    toast.success("Attached forensic evidence reference");
    await loadDetail();
  };

  const handleLinkAlert = async () => {
    if (!detail || !linkAlertId) return;
    setBusy(true);
    if (isDemoMode || !accessToken) {
      const found = orgAlerts.find((a) => a.id === linkAlertId);
      if (found) {
        setDetail((prev) =>
          prev
            ? {
                ...prev,
                linked_alerts: prev.linked_alerts.some((a) => a.id === found.id)
                  ? prev.linked_alerts
                  : [...prev.linked_alerts, found],
              }
            : prev
        );
      }
      setLinkAlertId("");
      setBusy(false);
      toast.success("Linked alert to incident (Demo Mode)");
      return;
    }

    const res = await linkIncidentAlertsApi(
      accessToken,
      detail.id,
      [linkAlertId],
      activeOrgId
    );
    setBusy(false);
    if (!res.ok) {
      toast.error(res.error ?? "Failed to link alert");
      return;
    }
    setLinkAlertId("");
    toast.success("Linked security alert to incident");
    await loadDetail();
  };

  const handleRunPlaybook = async (
    playbook: ResponsePlaybookRecord,
    mode: "simulated" | "request_approval"
  ) => {
    if (!detail) return;
    setBusy(true);
    if (isDemoMode || !accessToken) {
      const now = new Date().toISOString();
      const simulated = mode === "simulated";
      setDetail((prev) =>
        prev
          ? {
              ...prev,
              status: "containment_proposed",
              playbook_executions: [
                {
                  id: `exec-${Date.now()}`,
                  incident_id: prev.id,
                  playbook_key: playbook.playbook_key,
                  action_name: playbook.name,
                  target: playbookTarget.trim() || prev.case_number,
                  execution_mode: simulated ? "simulated" : "approved_action",
                  status: simulated ? "simulated_completed" : "pending_approval",
                  requires_human_approval: true,
                  approved_by: null,
                  approved_by_name: null,
                  approved_at: null,
                  executed_by: "demo",
                  executed_by_name: "SOC Analyst (Demo)",
                  result_summary: simulated
                    ? `[SIMULATED] Executed ${playbook.steps.length} defensive steps cleanly.`
                    : `[APPROVAL REQUIRED] Queued '${playbook.name}' for human approval.`,
                  safety_notice: simulated
                    ? "SIMULATED CONTAINMENT ONLY — No destructive changes made."
                    : "HUMAN APPROVAL REQUIRED — Pending sign-off.",
                  created_at: now,
                },
                ...prev.playbook_executions,
              ],
            }
          : prev
      );
      setPlaybookNotes("");
      setBusy(false);
      toast.success(
        simulated
          ? `Executed simulated playbook '${playbook.name}'`
          : `Queued human approval request for '${playbook.name}'`
      );
      return;
    }

    const res = await executePlaybookApi(
      accessToken,
      detail.id,
      playbook.playbook_key,
      {
        target: playbookTarget.trim() || undefined,
        execution_mode: mode,
        notes: playbookNotes.trim() || undefined,
      },
      activeOrgId
    );
    setBusy(false);
    if (!res.ok) {
      toast.error(res.error ?? "Playbook execution failed");
      return;
    }
    setPlaybookNotes("");
    toast.success(
      mode === "simulated"
        ? `Simulated containment completed for '${playbook.name}'`
        : "Containment proposal queued for human Administrator approval"
    );
    await loadDetail();
  };

  const handleContainmentApproval = async (executionId: string, approved: boolean) => {
    if (!detail) return;
    setBusy(true);
    if (isDemoMode || !accessToken) {
      const now = new Date().toISOString();
      setDetail((prev) =>
        prev
          ? {
              ...prev,
              playbook_executions: prev.playbook_executions.map((ex) =>
                ex.id === executionId
                  ? {
                      ...ex,
                      status: approved ? "approved_executed" : "rejected",
                      approved_by: "demo-admin",
                      approved_by_name: "Admin (Demo)",
                      approved_at: now,
                      safety_notice: approved
                        ? "Human-approved defensive recommendation recorded safely."
                        : "Rejected during human review.",
                    }
                  : ex
              ),
            }
          : prev
      );
      setApprovalNotes("");
      setBusy(false);
      toast.success(
        approved
          ? "Human approval recorded (Demo Mode)"
          : "Containment proposal rejected (Demo Mode)"
      );
      return;
    }

    const res = await approveContainmentApi(
      accessToken,
      detail.id,
      executionId,
      {
        approved,
        approval_notes: approvalNotes.trim() || undefined,
      },
      activeOrgId
    );
    setBusy(false);
    if (!res.ok) {
      toast.error(res.error ?? "Unable to submit approval");
      return;
    }
    setApprovalNotes("");
    toast.success(approved ? "Containment recommendation approved" : "Proposal rejected");
    await loadDetail();
  };

  if (loading && !detail) {
    return (
      <div className="text-muted-foreground py-12 text-center text-sm">
        Loading incident investigation workspace...
      </div>
    );
  }

  if (!detail) {
    return (
      <Card className="glass-panel">
        <CardHeader>
          <CardTitle>Incident Not Found</CardTitle>
          <CardDescription>
            The requested case was not found in your active organization.
          </CardDescription>
        </CardHeader>
        <CardContent>
          <Button asChild size="sm" variant="outline">
            <Link href="/dashboard/incidents">
              <ArrowLeft className="size-3.5" />
              Back to Incidents
            </Link>
          </Button>
        </CardContent>
      </Card>
    );
  }

  const currentStageIndex = LIFECYCLE_STAGES.findIndex((s) => s.key === detail.status);

  return (
    <div className="space-y-6">
      {/* Top Back & Case Header */}
      <div className="flex flex-col justify-between gap-4 lg:flex-row lg:items-start">
        <div className="space-y-2">
          <Button asChild size="xs" variant="ghost" className="px-0">
            <Link href="/dashboard/incidents">
              <ArrowLeft className="size-3.5" />
              All Incident Cases
            </Link>
          </Button>
          <div className="flex flex-wrap items-center gap-2">
            <span className="text-primary font-mono text-sm font-bold">
              {detail.case_number}
            </span>
            <SeverityBadge severity={toSeverityLevel(detail.severity)} />
            <Badge variant="default" className="font-mono text-[10px] uppercase">
              {detail.status.replace("_", " ")}
            </Badge>
            {detail.is_synthetic && (
              <Badge variant="warning" className="font-mono text-[10px]">
                SYNTHETIC DEMO
              </Badge>
            )}
          </div>
          <h2 className="font-heading text-xl font-bold">{detail.title}</h2>
          {detail.summary && (
            <p className="text-muted-foreground max-w-3xl text-xs">{detail.summary}</p>
          )}
        </div>

        {/* Assignment + Quick Stage Selector */}
        {canWrite && (
          <div className="flex flex-wrap items-center gap-2">
            <select
              aria-label="Assign SOC analyst"
              value={detail.assigned_to ?? ""}
              disabled={busy}
              onChange={(e) =>
                void handleLifecycleUpdate({
                  assigned_to: e.target.value || undefined,
                  unassign: e.target.value === "",
                })
              }
              className="border-input bg-background h-9 rounded-md border px-2.5 text-xs"
            >
              <option value="">Unassigned Analyst</option>
              {members.map((m) => (
                <option key={m.user_id} value={m.user_id}>
                  {m.full_name || m.email} ({m.role})
                </option>
              ))}
              {members.length === 0 && (
                <option value="aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa2">
                  SOC Analyst (Demo)
                </option>
              )}
            </select>

            <select
              aria-label="Update incident severity"
              value={detail.severity}
              disabled={busy}
              onChange={(e) =>
                void handleLifecycleUpdate({
                  severity: e.target.value as "low" | "medium" | "high" | "critical",
                })
              }
              className="border-input bg-background h-9 rounded-md border px-2.5 text-xs"
            >
              <option value="critical">Critical Severity</option>
              <option value="high">High Severity</option>
              <option value="medium">Medium Severity</option>
              <option value="low">Low Severity</option>
            </select>
          </div>
        )}
      </div>

      {/* 6-Stage Lifecycle Stepper */}
      <Card className="glass-panel">
        <CardContent className="pt-5">
          <div className="grid grid-cols-2 gap-2 sm:grid-cols-3 lg:grid-cols-6">
            {LIFECYCLE_STAGES.map((stage, idx) => {
              const isCurrent = detail.status === stage.key;
              const isPast = currentStageIndex > idx;
              const canTransition =
                canWrite && !isCurrent && detail.allowed_transitions.includes(stage.key);
              return (
                <button
                  key={stage.key}
                  type="button"
                  disabled={!canTransition || busy}
                  onClick={() => void handleLifecycleUpdate({ status: stage.key })}
                  className={`rounded-lg border px-3 py-2 text-left transition ${
                    isCurrent
                      ? "text-foreground border-[#00D9FF] bg-[#00D9FF]/15"
                      : isPast
                        ? "border-emerald-500/40 bg-emerald-500/10 text-emerald-400"
                        : canTransition
                          ? "hover:border-primary/60 border-border/60 cursor-pointer"
                          : "border-border/40 opacity-60"
                  }`}
                >
                  <div className="flex items-center justify-between font-mono text-[10px] uppercase">
                    <span>Stage {idx + 1}</span>
                    {isCurrent && <span className="text-[#00D9FF]">Active</span>}
                    {isPast && <CheckCircle2 className="size-3" />}
                  </div>
                  <div className="mt-1 text-xs font-semibold">{stage.label}</div>
                </button>
              );
            })}
          </div>
        </CardContent>
      </Card>

      {/* Main Investigation Tabs */}
      <Tabs defaultValue="alerts" className="space-y-4">
        <TabsList className="flex h-auto w-full flex-wrap justify-start gap-1.5 p-1.5 group-data-[orientation=horizontal]/tabs:h-auto [&_[data-slot=tabs-trigger]]:h-8 [&_[data-slot=tabs-trigger]]:flex-none">
          <TabsTrigger value="alerts">
            <ShieldAlert className="mr-1.5 size-3.5" />
            Linked Alerts ({detail.linked_alerts.length})
          </TabsTrigger>
          <TabsTrigger value="timeline">
            <Clock className="mr-1.5 size-3.5" />
            Timeline ({detail.timeline.length})
          </TabsTrigger>
          <TabsTrigger value="notes-evidence">
            <FileCheck2 className="mr-1.5 size-3.5" />
            Notes &amp; Evidence ({detail.notes.length + detail.evidence_refs.length})
          </TabsTrigger>
          <TabsTrigger value="playbooks">
            <Sparkles className="mr-1.5 size-3.5" />
            Playbooks &amp; Containment ({detail.playbook_executions.length})
          </TabsTrigger>
          <TabsTrigger value="review">
            <ShieldCheck className="mr-1.5 size-3.5" />
            Resolution &amp; PIR
          </TabsTrigger>
          <TabsTrigger value="audit">
            <History className="mr-1.5 size-3.5" />
            Audit History ({detail.audit_history.length})
          </TabsTrigger>
        </TabsList>

        {/* 1. Linked Alerts */}
        <TabsContent value="alerts" className="space-y-4">
          <Card className="glass-panel">
            <CardHeader className="flex flex-col justify-between gap-3 sm:flex-row sm:items-center">
              <div>
                <CardTitle className="text-base">Correlated Security Alerts</CardTitle>
                <CardDescription className="text-xs">
                  Alerts attached to this case via correlation rules or analyst
                  escalation.
                </CardDescription>
              </div>
              {canWrite && orgAlerts.length > 0 && (
                <div className="flex items-center gap-2">
                  <select
                    aria-label="Select alert to link"
                    value={linkAlertId}
                    onChange={(e) => setLinkAlertId(e.target.value)}
                    className="border-input bg-background h-8 max-w-xs rounded-md border px-2 text-xs"
                  >
                    <option value="">Link existing alert...</option>
                    {orgAlerts.map((a) => (
                      <option key={a.id} value={a.id}>
                        {a.title} ({a.severity})
                      </option>
                    ))}
                  </select>
                  <Button
                    size="xs"
                    disabled={!linkAlertId || busy}
                    onClick={() => void handleLinkAlert()}
                  >
                    <Link2 className="size-3" />
                    Link
                  </Button>
                </div>
              )}
            </CardHeader>
            <CardContent>
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>Alert Title</TableHead>
                    <TableHead>Source / Category</TableHead>
                    <TableHead>Severity</TableHead>
                    <TableHead>Confidence</TableHead>
                    <TableHead>Events</TableHead>
                    <TableHead>Detected</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {detail.linked_alerts.length === 0 ? (
                    <TableRow>
                      <TableCell
                        colSpan={6}
                        className="text-muted-foreground py-6 text-center text-xs"
                      >
                        No alerts linked yet. Select an organization alert above to link
                        it.
                      </TableCell>
                    </TableRow>
                  ) : (
                    detail.linked_alerts.map((al) => (
                      <TableRow key={al.id}>
                        <TableCell className="text-xs font-medium">{al.title}</TableCell>
                        <TableCell className="font-mono text-xs">
                          {al.source} · {al.alert_category}
                        </TableCell>
                        <TableCell>
                          <SeverityBadge severity={toSeverityLevel(al.severity)} />
                        </TableCell>
                        <TableCell className="font-mono text-xs">
                          {Math.round(al.confidence_score * 100)}%
                        </TableCell>
                        <TableCell className="font-mono text-xs">
                          {al.linked_event_ids.length || 1}
                        </TableCell>
                        <TableCell className="text-muted-foreground font-mono text-[11px]">
                          {new Date(al.detected_at).toLocaleString()}
                        </TableCell>
                      </TableRow>
                    ))
                  )}
                </TableBody>
              </Table>
            </CardContent>
          </Card>
        </TabsContent>

        {/* 2. Investigation Timeline */}
        <TabsContent value="timeline">
          <Card className="glass-panel">
            <CardHeader>
              <CardTitle className="text-base">Investigation Activity Timeline</CardTitle>
              <CardDescription className="text-xs">
                Chronological sequence of automated detections, analyst actions,
                containment simulations, and status transitions.
              </CardDescription>
            </CardHeader>
            <CardContent>
              <div className="space-y-4">
                {detail.timeline.map((entry) => (
                  <div
                    key={entry.id}
                    className="border-border/70 relative border-l-2 pl-4"
                  >
                    <span className="absolute top-1.5 -left-[5px] size-2 rounded-full bg-[#00D9FF]" />
                    <div className="flex flex-wrap items-center gap-2">
                      <Badge variant="outline" className="font-mono text-[10px]">
                        {entry.event_type}
                      </Badge>
                      <span className="text-muted-foreground font-mono text-[11px]">
                        {new Date(entry.occurred_at).toLocaleString()}
                      </span>
                      <span className="text-muted-foreground text-xs">
                        · {entry.actor_name ?? "System"}
                      </span>
                    </div>
                    <p className="mt-1 text-xs">{entry.description}</p>
                  </div>
                ))}
              </div>
            </CardContent>
          </Card>
        </TabsContent>

        {/* 3. Notes & Evidence */}
        <TabsContent value="notes-evidence" className="grid gap-4 lg:grid-cols-2">
          <Card className="glass-panel">
            <CardHeader>
              <CardTitle className="text-base">Investigation Notes</CardTitle>
              <CardDescription className="text-xs">
                Document findings, attribution context, and triage observations.
              </CardDescription>
            </CardHeader>
            <CardContent className="space-y-4">
              {canWrite && (
                <div className="space-y-2 rounded-lg border p-3">
                  <textarea
                    rows={3}
                    value={noteContent}
                    onChange={(e) => setNoteContent(e.target.value)}
                    placeholder="Add SOC investigation note..."
                    className="border-input bg-background w-full rounded-md border p-2 text-xs"
                  />
                  <div className="flex items-center justify-between">
                    <label className="flex cursor-pointer items-center gap-1.5 text-xs">
                      <input
                        type="checkbox"
                        checked={notePinned}
                        onChange={(e) => setNotePinned(e.target.checked)}
                      />
                      Pin note to case top
                    </label>
                    <Button
                      size="xs"
                      disabled={!noteContent.trim() || busy}
                      onClick={() => void handleAddNote()}
                    >
                      <MessageSquarePlus className="size-3.5" />
                      Add Note
                    </Button>
                  </div>
                </div>
              )}

              <div className="space-y-2">
                {detail.notes.length === 0 ? (
                  <p className="text-muted-foreground text-xs">
                    No investigation notes added yet.
                  </p>
                ) : (
                  detail.notes.map((n) => (
                    <div
                      key={n.id}
                      className={`rounded-md border p-3 text-xs ${
                        n.is_pinned ? "border-[#00D9FF]/50 bg-[#00D9FF]/5" : ""
                      }`}
                    >
                      <div className="flex items-center justify-between">
                        <span className="font-semibold">
                          {n.author_name ?? "SOC Analyst"}
                        </span>
                        <div className="flex items-center gap-1.5">
                          {n.is_pinned && <Pin className="size-3 text-[#00D9FF]" />}
                          <span className="text-muted-foreground font-mono text-[10px]">
                            {new Date(n.created_at).toLocaleString()}
                          </span>
                        </div>
                      </div>
                      <p className="mt-1 whitespace-pre-wrap">{n.content}</p>
                    </div>
                  ))
                )}
              </div>
            </CardContent>
          </Card>

          <Card className="glass-panel">
            <CardHeader>
              <CardTitle className="text-base">Forensic Evidence References</CardTitle>
              <CardDescription className="text-xs">
                Chain-of-custody artifact references, SHA-256 digests, and event slices
                linked to this incident.
              </CardDescription>
            </CardHeader>
            <CardContent className="space-y-4">
              {canWrite && (
                <div className="space-y-2 rounded-lg border p-3">
                  <div className="grid grid-cols-2 gap-2">
                    <Input
                      value={evidenceTitle}
                      onChange={(e) => setEvidenceTitle(e.target.value)}
                      placeholder="Artifact title (e.g., auth_slice.json)"
                      className="h-8 text-xs"
                    />
                    <select
                      value={evidenceType}
                      onChange={(e) =>
                        setEvidenceType(
                          e.target.value as
                            | "pcap"
                            | "memory_dump"
                            | "disk_image"
                            | "log_bundle"
                            | "zap_report"
                            | "event_ref"
                            | "other"
                        )
                      }
                      className="border-input bg-background h-8 rounded-md border px-2 text-xs"
                    >
                      <option value="log_bundle">Log Bundle</option>
                      <option value="pcap">PCAP Capture</option>
                      <option value="memory_dump">Memory Dump</option>
                      <option value="event_ref">SIEM Event Ref</option>
                      <option value="zap_report">OWASP ZAP Report</option>
                      <option value="other">Other</option>
                    </select>
                  </div>
                  <Input
                    value={evidenceRef}
                    onChange={(e) => setEvidenceRef(e.target.value)}
                    placeholder="Storage URI or reference (e.g., evidence/sentinel/sample.json)"
                    className="h-8 font-mono text-xs"
                  />
                  <Input
                    value={evidenceHash}
                    onChange={(e) => setEvidenceHash(e.target.value)}
                    placeholder="SHA-256 checksum (optional)"
                    className="h-8 font-mono text-xs"
                  />
                  <div className="flex justify-end">
                    <Button
                      size="xs"
                      disabled={busy}
                      onClick={() => void handleAttachEvidence()}
                    >
                      Attach Evidence Ref
                    </Button>
                  </div>
                </div>
              )}

              <div className="space-y-2">
                {detail.evidence_refs.map((ev) => (
                  <div key={ev.id} className="rounded-md border p-3 text-xs">
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-semibold">{ev.title}</span>
                      <Badge variant="outline" className="font-mono text-[10px]">
                        {ev.artifact_type}
                      </Badge>
                    </div>
                    <p className="text-primary mt-1 font-mono text-[11px]">
                      {ev.reference}
                    </p>
                    {ev.sha256_hash && (
                      <p className="text-muted-foreground mt-0.5 truncate font-mono text-[10px]">
                        SHA-256: {ev.sha256_hash}
                      </p>
                    )}
                    {ev.notes && (
                      <p className="text-muted-foreground mt-1 text-[11px]">{ev.notes}</p>
                    )}
                  </div>
                ))}
              </div>
            </CardContent>
          </Card>
        </TabsContent>

        {/* 4. Defensive Playbooks & Simulated Containment */}
        <TabsContent value="playbooks" className="space-y-4">
          <div className="flex items-start gap-2.5 rounded-lg border border-cyan-500/40 bg-cyan-500/10 p-3 text-xs text-cyan-200">
            <FlaskConical className="mt-0.5 size-4 shrink-0 text-[#00D9FF]" />
            <div>
              <strong>Safe Containment Guardrails Enforced:</strong> All playbook
              containment runs execute in{" "}
              <span className="font-mono underline">SIMULATED MODE</span> by default.
              Automatic host deletion, OS tampering, or unauthorized blocking are
              disabled. Requesting any non-simulated action enters{" "}
              <span className="font-mono">pending_approval</span> until an Administrator
              provides explicit human sign-off.
            </div>
          </div>

          {canWrite && (
            <Card className="glass-panel">
              <CardHeader className="pb-3">
                <CardTitle className="text-sm font-semibold">
                  Containment Target &amp; Analyst Rationale
                </CardTitle>
              </CardHeader>
              <CardContent className="grid gap-3 sm:grid-cols-2">
                <Input
                  value={playbookTarget}
                  onChange={(e) => setPlaybookTarget(e.target.value)}
                  placeholder={`Target IP/host (default: ${detail.case_number})`}
                  className="h-9 font-mono text-xs"
                />
                <Input
                  value={playbookNotes}
                  onChange={(e) => setPlaybookNotes(e.target.value)}
                  placeholder="Optional analyst rationale..."
                  className="h-9 text-xs"
                />
              </CardContent>
            </Card>
          )}

          <div className="grid gap-4 lg:grid-cols-2">
            {playbooks.map((pb) => (
              <Card key={pb.id} className="glass-panel flex flex-col justify-between">
                <CardHeader>
                  <div className="flex items-center justify-between gap-2">
                    <Badge variant="purple" className="font-mono text-[10px]">
                      {pb.category}
                    </Badge>
                    <Badge variant="outline" className="font-mono text-[10px]">
                      {pb.steps.length} defensive steps
                    </Badge>
                  </div>
                  <CardTitle className="text-sm">{pb.name}</CardTitle>
                  <CardDescription className="text-xs">{pb.description}</CardDescription>
                </CardHeader>
                <CardContent className="space-y-3">
                  <ol className="space-y-1.5 text-xs">
                    {pb.steps.map((st) => (
                      <li
                        key={st.step_number}
                        className="bg-muted/30 flex items-start justify-between gap-2 rounded border px-2.5 py-1.5"
                      >
                        <div>
                          <span className="font-mono font-semibold">
                            {st.step_number}. {st.title}
                          </span>
                          <p className="text-muted-foreground text-[11px]">
                            {st.description}
                          </p>
                        </div>
                        {st.requires_approval && (
                          <Badge
                            variant="warning"
                            className="shrink-0 font-mono text-[9px]"
                          >
                            SIM / APPROVAL
                          </Badge>
                        )}
                      </li>
                    ))}
                  </ol>

                  {canWrite && (
                    <div className="flex flex-wrap gap-2 pt-1">
                      <Button
                        size="xs"
                        disabled={busy}
                        onClick={() => void handleRunPlaybook(pb, "simulated")}
                      >
                        <Play className="size-3" />
                        Run Simulated Containment
                      </Button>
                      <Button
                        size="xs"
                        variant="outline"
                        disabled={busy}
                        onClick={() => void handleRunPlaybook(pb, "request_approval")}
                      >
                        <UserCheck className="size-3" />
                        Propose for Human Approval
                      </Button>
                    </div>
                  )}
                </CardContent>
              </Card>
            ))}
          </div>

          {/* Execution & Approval Ledger */}
          <Card className="glass-panel">
            <CardHeader>
              <CardTitle className="text-base">
                Containment Simulation &amp; Approval Ledger
              </CardTitle>
            </CardHeader>
            <CardContent className="space-y-3">
              {detail.playbook_executions.length === 0 ? (
                <p className="text-muted-foreground text-xs">
                  No defensive playbooks executed on this incident yet.
                </p>
              ) : (
                detail.playbook_executions.map((ex) => (
                  <div key={ex.id} className="space-y-2 rounded-lg border p-3 text-xs">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="font-semibold">{ex.action_name}</span>
                        <Badge
                          variant={
                            ex.status === "simulated_completed"
                              ? "default"
                              : ex.status === "approved_executed"
                                ? "success"
                                : ex.status === "rejected"
                                  ? "destructive"
                                  : "warning"
                          }
                          className="font-mono text-[10px] uppercase"
                        >
                          {ex.status.replace("_", " ")}
                        </Badge>
                        <Badge variant="outline" className="font-mono text-[10px]">
                          {ex.execution_mode === "simulated"
                            ? "SIMULATED DEFAULT"
                            : "HUMAN APPROVAL GATE"}
                        </Badge>
                      </div>
                      <span className="text-muted-foreground font-mono text-[11px]">
                        {new Date(ex.created_at).toLocaleString()}
                      </span>
                    </div>
                    <p>{ex.result_summary}</p>
                    <p className="text-muted-foreground font-mono text-[11px]">
                      {ex.safety_notice}
                    </p>

                    {ex.status === "pending_approval" && isAdmin && (
                      <div className="flex flex-wrap items-center gap-2 border-t pt-2">
                        <Input
                          value={approvalNotes}
                          onChange={(e) => setApprovalNotes(e.target.value)}
                          placeholder="Administrator review notes..."
                          className="h-8 max-w-xs text-xs"
                        />
                        <Button
                          size="xs"
                          disabled={busy}
                          onClick={() => void handleContainmentApproval(ex.id, true)}
                        >
                          <CheckCircle2 className="size-3" />
                          Approve Action
                        </Button>
                        <Button
                          size="xs"
                          variant="destructive"
                          disabled={busy}
                          onClick={() => void handleContainmentApproval(ex.id, false)}
                        >
                          <XCircle className="size-3" />
                          Reject
                        </Button>
                      </div>
                    )}
                  </div>
                ))
              )}
            </CardContent>
          </Card>
        </TabsContent>

        {/* 5. Resolution & Post-Incident Review */}
        <TabsContent value="review">
          <Card className="glass-panel">
            <CardHeader>
              <CardTitle className="text-base">
                Incident Resolution &amp; Post-Incident Review (PIR)
              </CardTitle>
              <CardDescription className="text-xs">
                Capture root cause, remediation summary, and lessons learned before
                closing the case.
              </CardDescription>
            </CardHeader>
            <CardContent className="space-y-4">
              <div className="grid gap-4 md:grid-cols-2">
                <div className="space-y-1">
                  <label className="text-xs font-medium">Root Cause</label>
                  <textarea
                    rows={3}
                    value={rootCause}
                    onChange={(e) => setRootCause(e.target.value)}
                    disabled={!canWrite}
                    placeholder="Identify initial access vector or misconfiguration..."
                    className="border-input bg-background w-full rounded-md border p-2 text-xs"
                  />
                </div>
                <div className="space-y-1">
                  <label className="text-xs font-medium">Resolution Summary</label>
                  <textarea
                    rows={3}
                    value={resSummary}
                    onChange={(e) => setResSummary(e.target.value)}
                    disabled={!canWrite}
                    placeholder="Document verified remediation and containment results..."
                    className="border-input bg-background w-full rounded-md border p-2 text-xs"
                  />
                </div>
              </div>

              <div className="grid gap-4 md:grid-cols-2">
                <div className="space-y-1">
                  <label className="text-xs font-medium">Lessons Learned</label>
                  <textarea
                    rows={3}
                    value={lessonsLearned}
                    onChange={(e) => setLessonsLearned(e.target.value)}
                    disabled={!canWrite}
                    placeholder="Detection tuning, correlation threshold updates, MFA gaps..."
                    className="border-input bg-background w-full rounded-md border p-2 text-xs"
                  />
                </div>
                <div className="space-y-1">
                  <label className="text-xs font-medium">
                    Post-Incident Review Notes
                  </label>
                  <textarea
                    rows={3}
                    value={pirText}
                    onChange={(e) => setPirText(e.target.value)}
                    disabled={!canWrite}
                    placeholder="Formal stakeholder summary & follow-up recommendations..."
                    className="border-input bg-background w-full rounded-md border p-2 text-xs"
                  />
                </div>
              </div>

              {canWrite && (
                <div className="flex flex-wrap justify-end gap-2">
                  <Button
                    size="sm"
                    variant="outline"
                    disabled={busy}
                    onClick={() =>
                      void handleLifecycleUpdate({
                        resolution_summary: resSummary,
                        root_cause: rootCause,
                        lessons_learned: lessonsLearned,
                        post_incident_review: pirText,
                      })
                    }
                  >
                    Save Review Draft
                  </Button>
                  {detail.allowed_transitions.includes("resolved") && (
                    <Button
                      size="sm"
                      disabled={busy}
                      onClick={() =>
                        void handleLifecycleUpdate({
                          status: "resolved",
                          resolution_summary: resSummary,
                          root_cause: rootCause,
                          lessons_learned: lessonsLearned,
                          post_incident_review: pirText,
                        })
                      }
                    >
                      <CheckCircle2 className="size-3.5" />
                      Resolve Incident
                    </Button>
                  )}
                  {detail.allowed_transitions.includes("closed") && (
                    <Button
                      size="sm"
                      variant="secondary"
                      disabled={busy}
                      onClick={() =>
                        void handleLifecycleUpdate({
                          status: "closed",
                          resolution_summary: resSummary,
                          root_cause: rootCause,
                          lessons_learned: lessonsLearned,
                          post_incident_review: pirText,
                        })
                      }
                    >
                      Close Case
                    </Button>
                  )}
                </div>
              )}
            </CardContent>
          </Card>
        </TabsContent>

        {/* 6. Immutable Audit History */}
        <TabsContent value="audit">
          <Card className="glass-panel">
            <CardHeader>
              <CardTitle className="text-base">
                Immutable Incident Audit History
              </CardTitle>
              <CardDescription className="text-xs">
                Append-only record of all API and operator actions affecting this case.
              </CardDescription>
            </CardHeader>
            <CardContent>
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>Timestamp</TableHead>
                    <TableHead>Action</TableHead>
                    <TableHead>Outcome</TableHead>
                    <TableHead>Metadata</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {detail.audit_history.map((log) => (
                    <TableRow key={log.id}>
                      <TableCell className="font-mono text-[11px]">
                        {new Date(log.created_at).toLocaleString()}
                      </TableCell>
                      <TableCell>
                        <Badge variant="outline" className="font-mono text-[10px]">
                          {log.action}
                        </Badge>
                      </TableCell>
                      <TableCell>
                        <Badge
                          variant={log.outcome === "allowed" ? "success" : "destructive"}
                          className="font-mono text-[10px]"
                        >
                          {log.outcome}
                        </Badge>
                      </TableCell>
                      <TableCell className="max-w-md truncate font-mono text-[11px]">
                        {JSON.stringify(log.metadata)}
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </CardContent>
          </Card>
        </TabsContent>
      </Tabs>
    </div>
  );
}

export default function IncidentDetailPage() {
  return (
    <Suspense
      fallback={
        <div className="text-muted-foreground py-12 text-center text-sm">
          Loading incident investigation workspace...
        </div>
      }
    >
      <IncidentDetailContent />
    </Suspense>
  );
}
