"use client";

import Link from "next/link";
import { useRouter } from "next/navigation";
import { useCallback, useEffect, useMemo, useState } from "react";
import {
  ArrowRight,
  FlaskConical,
  Plus,
  Search,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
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
import {
  LIFECYCLE_STAGES,
  PHASE5_DEMO_ALERTS,
  PHASE5_DEMO_INCIDENTS,
} from "@/data/phase5-demo-data";
import {
  createIncidentApi,
  fetchAlertsApi,
  fetchIncidentMetricsApi,
  fetchIncidentsApi,
  fetchOrganizationMembers,
  type AlertRecord,
  type IncidentMetricsRecord,
  type IncidentRecord,
  type OrganizationMemberRecord,
} from "@/lib/api";

const STATUS_BADGE_VARIANT: Record<
  string,
  "destructive" | "warning" | "default" | "purple" | "success" | "outline"
> = {
  new: "destructive",
  triaged: "warning",
  investigating: "purple",
  containment_proposed: "default",
  resolved: "success",
  closed: "outline",
  open: "destructive",
};

export default function IncidentsPage() {
  const router = useRouter();
  const { accessToken, activeOrgId, activeRole, isDemoMode } = useAuth();

  const [incidents, setIncidents] = useState<IncidentRecord[]>(PHASE5_DEMO_INCIDENTS);
  const [alerts, setAlerts] = useState<AlertRecord[]>(PHASE5_DEMO_ALERTS);
  const [members, setMembers] = useState<OrganizationMemberRecord[]>([]);
  const [metrics, setMetrics] = useState<IncidentMetricsRecord | null>(null);
  const [loading, setLoading] = useState(false);

  const [query, setQuery] = useState("");
  const [severityFilter, setSeverityFilter] = useState("all");
  const [statusFilter, setStatusFilter] = useState("all");

  // Manual Incident Creation modal
  const [createOpen, setCreateOpen] = useState(false);
  const [newTitle, setNewTitle] = useState("");
  const [newSummary, setNewSummary] = useState("");
  const [newSeverity, setNewSeverity] = useState<"low" | "medium" | "high" | "critical">(
    "high"
  );
  const [newAssignee, setNewAssignee] = useState("");
  const [selectedAlertIds, setSelectedAlertIds] = useState<string[]>([]);
  const [creating, setCreating] = useState(false);

  const canWrite =
    isDemoMode ||
    (Boolean(accessToken) &&
      (activeRole === "administrator" || activeRole === "soc_analyst"));

  const loadIncidents = useCallback(async () => {
    if (isDemoMode || !accessToken) {
      return;
    }
    setLoading(true);
    const [incRes, metricsRes, alertsRes, membersRes] = await Promise.all([
      fetchIncidentsApi(
        accessToken,
        {
          q: query || undefined,
          severity: severityFilter,
          status: statusFilter,
        },
        activeOrgId
      ),
      fetchIncidentMetricsApi(accessToken, activeOrgId),
      fetchAlertsApi(accessToken, {}, activeOrgId),
      fetchOrganizationMembers(accessToken, activeOrgId),
    ]);

    if (incRes.ok && incRes.data) setIncidents(incRes.data);
    if (metricsRes.ok && metricsRes.data) setMetrics(metricsRes.data);
    if (alertsRes.ok && alertsRes.data) setAlerts(alertsRes.data);
    if (membersRes.ok && membersRes.data) setMembers(membersRes.data);
    setLoading(false);
  }, [accessToken, activeOrgId, isDemoMode, query, severityFilter, statusFilter]);

  useEffect(() => {
    const id = requestAnimationFrame(() => {
      void loadIncidents();
    });
    return () => cancelAnimationFrame(id);
  }, [loadIncidents]);

  const displayedIncidents = useMemo(() => {
    if (!isDemoMode && accessToken) return incidents;
    return incidents.filter((inc) => {
      if (severityFilter !== "all" && inc.severity !== severityFilter) return false;
      if (statusFilter !== "all" && inc.status !== statusFilter) return false;
      if (query.trim()) {
        const needle = query.trim().toLowerCase();
        if (
          !inc.case_number.toLowerCase().includes(needle) &&
          !inc.title.toLowerCase().includes(needle) &&
          !(inc.summary ?? "").toLowerCase().includes(needle)
        ) {
          return false;
        }
      }
      return true;
    });
  }, [accessToken, incidents, isDemoMode, query, severityFilter, statusFilter]);

  const chartStatusData = useMemo(() => {
    return LIFECYCLE_STAGES.map((stage) => {
      const count = metrics
        ? (metrics.by_status[stage.key] ?? 0)
        : incidents.filter((i) => i.status === stage.key).length;
      const shortStage =
        stage.key === "containment_proposed" ? "Containment" : stage.label;
      return {
        stage: shortStage,
        fullStage: stage.label,
        count,
        fill: stage.color,
      };
    });
  }, [incidents, metrics]);

  const severityChartData = useMemo(() => {
    const severities: Array<{ key: string; label: string; fill: string }> = [
      { key: "critical", label: "Critical", fill: "#EF4444" },
      { key: "high", label: "High", fill: "#F59E0B" },
      { key: "medium", label: "Medium", fill: "#6366F1" },
      { key: "low", label: "Low", fill: "#00D9FF" },
    ];
    return severities.map((s) => ({
      severity: s.label,
      count: metrics
        ? (metrics.by_severity[s.key] ?? 0)
        : incidents.filter((i) => i.severity === s.key).length,
      fill: s.fill,
    }));
  }, [incidents, metrics]);

  const summaryCounts = useMemo(() => {
    const active = incidents.filter(
      (i) => !["resolved", "closed"].includes(i.status)
    ).length;
    const containment = incidents.filter(
      (i) => i.status === "containment_proposed"
    ).length;
    const resolved = incidents.filter((i) =>
      ["resolved", "closed"].includes(i.status)
    ).length;
    return {
      total: incidents.length,
      active,
      containment,
      resolved,
      simulatedContainments: metrics?.simulated_containments_count ?? 1,
    };
  }, [incidents, metrics]);

  const toggleAlertSelection = (id: string) => {
    setSelectedAlertIds((prev) =>
      prev.includes(id) ? prev.filter((item) => item !== id) : [...prev, id]
    );
  };

  const handleCreateIncident = async () => {
    if (newTitle.trim().length < 3) {
      toast.error("Please enter an incident title (min 3 characters).");
      return;
    }
    setCreating(true);

    if (isDemoMode || !accessToken) {
      const createdId = `demo-inc-${Date.now()}`;
      const newRec: IncidentRecord = {
        id: createdId,
        organization_id: "11111111-1111-4111-8111-111111111111",
        case_number: `INC-2026-${String(incidents.length + 43).padStart(4, "0")}`,
        title: newTitle.trim(),
        summary: newSummary.trim() || null,
        severity: newSeverity,
        status: "new",
        assigned_to: newAssignee || null,
        assigned_to_name: newAssignee ? "SOC Analyst (Demo)" : null,
        created_by: null,
        source_alert_id: selectedAlertIds[0] ?? null,
        correlation_rule_id: null,
        linked_alerts_count: selectedAlertIds.length,
        is_synthetic: true,
        resolved_at: null,
        closed_at: null,
        created_at: new Date().toISOString(),
        updated_at: new Date().toISOString(),
      };
      setIncidents((prev) => [newRec, ...prev]);
      setCreating(false);
      setCreateOpen(false);
      setNewTitle("");
      setNewSummary("");
      setSelectedAlertIds([]);
      toast.success(`Created incident ${newRec.case_number} (Demo Mode)`);
      return;
    }

    const res = await createIncidentApi(
      accessToken,
      {
        title: newTitle.trim(),
        summary: newSummary.trim() || undefined,
        severity: newSeverity,
        assigned_to: newAssignee || undefined,
        alert_ids: selectedAlertIds,
      },
      activeOrgId
    );
    setCreating(false);
    if (!res.ok || !res.data) {
      toast.error(res.error ?? "Failed to create incident");
      return;
    }
    toast.success(`Created incident ${res.data.case_number}`);
    setCreateOpen(false);
    setNewTitle("");
    setNewSummary("");
    setSelectedAlertIds([]);
    router.push(`/dashboard/incidents/${res.data.id}`);
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col justify-between gap-4 sm:flex-row sm:items-center">
        <div>
          <h2 className="font-heading text-xl font-bold">Incident Response Management</h2>
          <p className="text-muted-foreground text-xs">
            Full response lifecycle: New &rarr; Triaged &rarr; Investigating &rarr;
            Containment Proposed &rarr; Resolved &rarr; Closed.
          </p>
        </div>

        {canWrite && (
          <Button size="sm" onClick={() => setCreateOpen(true)}>
            <Plus className="size-3.5" />
            Create Incident Case
          </Button>
        )}
      </div>

      {(isDemoMode || !accessToken) && (
        <div className="flex items-center gap-2 rounded-lg border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-xs text-amber-500">
          <FlaskConical className="size-4 shrink-0" />
          <span>
            <strong>Demo Mode Active:</strong> Showing synthetic incident response cases
            and simulated containment metrics. Containment actions remain simulated by
            default.
          </span>
        </div>
      )}

      {/* KPI Cards */}
      <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
        <Card className="glass-panel">
          <CardHeader className="pb-2">
            <CardDescription className="text-xs">Total Cases</CardDescription>
            <CardTitle className="font-heading text-2xl">{summaryCounts.total}</CardTitle>
          </CardHeader>
        </Card>
        <Card className="glass-panel">
          <CardHeader className="pb-2">
            <CardDescription className="text-xs">Active Investigation</CardDescription>
            <CardTitle className="font-heading text-2xl text-[#00D9FF]">
              {summaryCounts.active}
            </CardTitle>
          </CardHeader>
        </Card>
        <Card className="glass-panel">
          <CardHeader className="pb-2">
            <CardDescription className="text-xs">Simulated Containments</CardDescription>
            <CardTitle className="font-heading text-2xl text-[#6366F1]">
              {summaryCounts.simulatedContainments}
            </CardTitle>
          </CardHeader>
        </Card>
        <Card className="glass-panel">
          <CardHeader className="pb-2">
            <CardDescription className="text-xs">Resolved &amp; Closed</CardDescription>
            <CardTitle className="font-heading text-2xl text-[#22C55E]">
              {summaryCounts.resolved}
            </CardTitle>
          </CardHeader>
        </Card>
      </div>

      {/* Incident Status & Severity Charts */}
      <div className="grid gap-4 lg:grid-cols-3">
        <Card className="glass-panel lg:col-span-2">
          <CardHeader>
            <CardTitle className="text-sm font-semibold">
              Incident Lifecycle Distribution
            </CardTitle>
            <CardDescription className="text-xs">
              Live case distribution across all 6 response stages
            </CardDescription>
          </CardHeader>
          <CardContent className="h-56">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={chartStatusData}>
                <CartesianGrid strokeDasharray="3 3" stroke="rgba(148,163,184,0.15)" />
                <XAxis
                  dataKey="stage"
                  interval={0}
                  tick={{ fill: "#94A3B8", fontSize: 10 }}
                  axisLine={false}
                  tickLine={false}
                />
                <YAxis
                  allowDecimals={false}
                  tick={{ fill: "#94A3B8", fontSize: 11 }}
                  axisLine={false}
                  tickLine={false}
                />
                <Tooltip
                  contentStyle={{
                    backgroundColor: "#0D1424",
                    borderColor: "#1E293B",
                    borderRadius: "8px",
                    fontSize: "12px",
                  }}
                />
                <Bar dataKey="count" radius={[6, 6, 0, 0]}>
                  {chartStatusData.map((entry) => (
                    <Cell key={entry.stage} fill={entry.fill} />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </CardContent>
        </Card>

        <Card className="glass-panel">
          <CardHeader>
            <CardTitle className="text-sm font-semibold">Cases by Severity</CardTitle>
            <CardDescription className="text-xs">
              Prioritization profile across open &amp; closed cases
            </CardDescription>
          </CardHeader>
          <CardContent className="h-56">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={severityChartData} layout="vertical">
                <CartesianGrid strokeDasharray="3 3" stroke="rgba(148,163,184,0.15)" />
                <XAxis
                  type="number"
                  allowDecimals={false}
                  tick={{ fill: "#94A3B8", fontSize: 11 }}
                  axisLine={false}
                  tickLine={false}
                />
                <YAxis
                  type="category"
                  dataKey="severity"
                  tick={{ fill: "#94A3B8", fontSize: 11 }}
                  axisLine={false}
                  tickLine={false}
                  width={65}
                />
                <Tooltip
                  contentStyle={{
                    backgroundColor: "#0D1424",
                    borderColor: "#1E293B",
                    borderRadius: "8px",
                    fontSize: "12px",
                  }}
                />
                <Bar dataKey="count" radius={[0, 6, 6, 0]}>
                  {severityChartData.map((entry) => (
                    <Cell key={entry.severity} fill={entry.fill} />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </CardContent>
        </Card>
      </div>

      {/* Incidents Table */}
      <Card className="glass-panel">
        <CardHeader className="pb-3">
          <div className="flex flex-col gap-3 lg:flex-row lg:items-center lg:justify-between">
            <CardTitle className="flex items-center gap-2 text-base">
              <ShieldAlert className="size-4 text-[#00D9FF]" />
              Incident Response Cases ({displayedIncidents.length})
            </CardTitle>
            <div className="flex flex-wrap gap-2">
              <div className="relative min-w-[220px]">
                <Search className="text-muted-foreground absolute top-2.5 left-2.5 size-4" />
                <Input
                  value={query}
                  onChange={(e) => setQuery(e.target.value)}
                  placeholder="Search case # or title..."
                  className="h-9 pl-8 text-xs"
                />
              </div>
              <select
                aria-label="Filter incidents by severity"
                value={severityFilter}
                onChange={(e) => setSeverityFilter(e.target.value)}
                className="border-input bg-background h-9 rounded-md border px-2.5 text-xs"
              >
                <option value="all">All Severities</option>
                <option value="critical">Critical</option>
                <option value="high">High</option>
                <option value="medium">Medium</option>
                <option value="low">Low</option>
              </select>
              <select
                aria-label="Filter incidents by lifecycle stage"
                value={statusFilter}
                onChange={(e) => setStatusFilter(e.target.value)}
                className="border-input bg-background h-9 rounded-md border px-2.5 text-xs"
              >
                <option value="all">All Stages</option>
                {LIFECYCLE_STAGES.map((st) => (
                  <option key={st.key} value={st.key}>
                    {st.label}
                  </option>
                ))}
              </select>
            </div>
          </div>
        </CardHeader>
        <CardContent>
          <div className="overflow-x-auto">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Case Number</TableHead>
                  <TableHead>Incident Title</TableHead>
                  <TableHead>Severity</TableHead>
                  <TableHead>Lifecycle Stage</TableHead>
                  <TableHead>Linked Alerts</TableHead>
                  <TableHead>Assignee</TableHead>
                  <TableHead>Updated</TableHead>
                  <TableHead className="text-right">Investigation</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {loading && (
                  <TableRow>
                    <TableCell
                      colSpan={8}
                      className="text-muted-foreground py-8 text-center text-xs"
                    >
                      Loading incident response cases...
                    </TableCell>
                  </TableRow>
                )}
                {!loading && displayedIncidents.length === 0 && (
                  <TableRow>
                    <TableCell
                      colSpan={8}
                      className="text-muted-foreground py-8 text-center text-xs"
                    >
                      No incident cases match the selected filters.
                    </TableCell>
                  </TableRow>
                )}
                {displayedIncidents.map((inc) => (
                  <TableRow key={inc.id}>
                    <TableCell className="font-mono text-xs">
                      <div className="flex flex-col gap-1">
                        <span className="text-primary font-semibold">
                          {inc.case_number}
                        </span>
                        {inc.is_synthetic && (
                          <Badge variant="warning" className="w-fit font-mono text-[9px]">
                            SYNTHETIC
                          </Badge>
                        )}
                      </div>
                    </TableCell>
                    <TableCell className="max-w-sm min-w-[240px] whitespace-normal">
                      <div className="text-xs font-medium">{inc.title}</div>
                      {inc.summary && (
                        <div className="text-muted-foreground line-clamp-1 text-[11px]">
                          {inc.summary}
                        </div>
                      )}
                    </TableCell>
                    <TableCell>
                      <SeverityBadge severity={inc.severity} />
                    </TableCell>
                    <TableCell>
                      <Badge
                        variant={STATUS_BADGE_VARIANT[inc.status] ?? "outline"}
                        className="font-mono text-[10px] uppercase"
                      >
                        {inc.status.replace("_", " ")}
                      </Badge>
                    </TableCell>
                    <TableCell className="font-mono text-xs">
                      {inc.linked_alerts_count}
                    </TableCell>
                    <TableCell className="text-xs">
                      {inc.assigned_to_name ?? (
                        <span className="text-muted-foreground">Unassigned</span>
                      )}
                    </TableCell>
                    <TableCell className="text-muted-foreground font-mono text-[11px]">
                      {new Date(inc.updated_at).toLocaleDateString()}
                    </TableCell>
                    <TableCell className="text-right">
                      <Button asChild size="xs" variant="outline">
                        <Link href={`/dashboard/incidents/${inc.id}`}>
                          Investigate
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

      {/* Manual Incident Creation Dialog */}
      <Dialog open={createOpen} onOpenChange={setCreateOpen}>
        <DialogContent className="max-h-[90vh] max-w-lg overflow-x-hidden overflow-y-auto">
          <DialogHeader className="min-w-0 pr-6 text-left">
            <DialogTitle className="font-heading flex items-center gap-2 text-base">
              <ShieldCheck className="size-4 shrink-0 text-[#00D9FF]" />
              Create Incident Case
            </DialogTitle>
            <DialogDescription className="text-xs">
              Case will initialize in New stage with automatic investigation timeline and
              immutable audit tracking.
            </DialogDescription>
          </DialogHeader>

          <div className="min-w-0 space-y-3">
            <div className="min-w-0 space-y-1">
              <label className="text-xs font-medium">Incident Title</label>
              <Input
                value={newTitle}
                onChange={(e) => setNewTitle(e.target.value)}
                placeholder="e.g., Unusual outbound data transfer from test-ubuntu"
                className="w-full min-w-0"
              />
            </div>

            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <div className="min-w-0 space-y-1">
                <label className="text-xs font-medium">Severity</label>
                <select
                  value={newSeverity}
                  onChange={(e) =>
                    setNewSeverity(
                      e.target.value as "low" | "medium" | "high" | "critical"
                    )
                  }
                  className="border-input bg-background h-9 w-full min-w-0 rounded-md border px-2.5 text-xs leading-normal"
                >
                  <option value="critical">Critical</option>
                  <option value="high">High</option>
                  <option value="medium">Medium</option>
                  <option value="low">Low</option>
                </select>
              </div>
              <div className="min-w-0 space-y-1">
                <label className="text-xs font-medium">Assign SOC Analyst</label>
                <select
                  value={newAssignee}
                  onChange={(e) => setNewAssignee(e.target.value)}
                  className="border-input bg-background h-9 w-full min-w-0 rounded-md border px-2.5 text-xs leading-normal"
                >
                  <option value="">Unassigned</option>
                  {members.map((m) => (
                    <option key={m.user_id} value={m.user_id}>
                      {m.full_name || m.email} ({m.role})
                    </option>
                  ))}
                </select>
              </div>
            </div>

            <div className="min-w-0 space-y-1">
              <label className="text-xs font-medium">Executive Summary</label>
              <textarea
                rows={3}
                value={newSummary}
                onChange={(e) => setNewSummary(e.target.value)}
                placeholder="Scope, impacted endpoints, and initial triage notes..."
                className="border-input bg-background w-full min-w-0 rounded-md border p-2 text-xs"
              />
            </div>

            {alerts.length > 0 && (
              <div className="min-w-0 space-y-1.5">
                <label className="text-xs font-medium">
                  Link Correlated Alerts (Optional)
                </label>
                <div className="max-h-32 space-y-1 overflow-x-hidden overflow-y-auto rounded-md border p-2">
                  {alerts.slice(0, 8).map((a) => (
                    <label
                      key={a.id}
                      className="flex min-w-0 cursor-pointer items-center gap-2 text-xs"
                    >
                      <input
                        type="checkbox"
                        checked={selectedAlertIds.includes(a.id)}
                        onChange={() => toggleAlertSelection(a.id)}
                        className="size-3.5 shrink-0 rounded"
                      />
                      <span className="truncate">{a.title}</span>
                    </label>
                  ))}
                </div>
              </div>
            )}

            <div className="flex flex-col-reverse gap-2 pt-2 sm:flex-row sm:justify-end">
              <Button variant="outline" size="sm" onClick={() => setCreateOpen(false)}>
                Cancel
              </Button>
              <Button
                size="sm"
                disabled={creating}
                onClick={() => void handleCreateIncident()}
              >
                {creating ? "Creating..." : "Create Case"}
              </Button>
            </div>
          </div>
        </DialogContent>
      </Dialog>
    </div>
  );
}
