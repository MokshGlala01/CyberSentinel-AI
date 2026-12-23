"use client";

import Link from "next/link";
import { useRouter, useSearchParams } from "next/navigation";
import { Suspense, useCallback, useEffect, useMemo, useState } from "react";
import {
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  FlaskConical,
  Lock,
  Plus,
  RefreshCw,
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
  loadCombinedDemoIncidents,
  PHASE5_DEMO_ALERTS,
  saveStoredDemoIncident,
} from "@/data/phase5-demo-data";
import {
  createIncidentApi,
  fetchAlertsApi,
  fetchAssetsApi,
  fetchIncidentMetricsApi,
  fetchIncidentsApi,
  fetchOrganizationMembers,
  type AlertRecord,
  type AssetRecord,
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

const INCIDENT_CATEGORIES = [
  "Unauthorized Access",
  "Malware / Ransomware",
  "Data Exfiltration",
  "Phishing",
  "File Integrity",
  "Network Anomaly",
  "Vulnerability / Misconfiguration",
  "Policy Violation",
  "Other",
];

const DETECTION_SOURCES = [
  "Manual Report",
  "Wazuh SIEM",
  "Snort IDS",
  "Windows Event",
  "Linux Auth",
  "ML Anomaly Engine",
  "Nmap / OWASP ZAP",
  "Threat Intelligence",
  "SOC Correlation Engine",
];

const DEMO_ASSET_OPTIONS = [
  "test-ubuntu (192.0.2.10)",
  "prod-auth-01 (198.51.100.14)",
  "db-replica-03 (198.51.100.28)",
  "edge-fw-02 (203.0.113.2)",
];

function IncidentsPageContent() {
  const router = useRouter();
  const searchParams = useSearchParams();
  const {
    accessToken,
    activeOrgId,
    activeRole,
    isDemoMode,
    backendStatus = "idle",
    backendError = null,
    switchToDemoMode,
  } = useAuth();

  const isLiveAuthenticated = !isDemoMode && Boolean(accessToken);

  const [incidents, setIncidents] = useState<IncidentRecord[]>(() =>
    isLiveAuthenticated ? [] : loadCombinedDemoIncidents()
  );
  const [alerts, setAlerts] = useState<AlertRecord[]>(() =>
    isLiveAuthenticated ? [] : PHASE5_DEMO_ALERTS
  );
  const [assets, setAssets] = useState<AssetRecord[]>([]);
  const [members, setMembers] = useState<OrganizationMemberRecord[]>([]);
  const [metrics, setMetrics] = useState<IncidentMetricsRecord | null>(null);
  const [loading, setLoading] = useState(false);
  const [apiError, setApiError] = useState<string | null>(null);
  const [lastCreated, setLastCreated] = useState<IncidentRecord | null>(null);

  const [query, setQuery] = useState("");
  const [severityFilter, setSeverityFilter] = useState("all");
  const [statusFilter, setStatusFilter] = useState("all");
  const [datasetFilter, setDatasetFilter] = useState<"all" | "live" | "synthetic">("all");

  // Manual Incident Creation modal state
  const [createOpen, setCreateOpen] = useState(false);
  const [newTitle, setNewTitle] = useState("");
  const [newSummary, setNewSummary] = useState("");
  const [newSeverity, setNewSeverity] = useState<"low" | "medium" | "high" | "critical">(
    "high"
  );
  const [newCategory, setNewCategory] = useState(INCIDENT_CATEGORIES[0]);
  const [newAsset, setNewAsset] = useState("");
  const [newDetectionSource, setNewDetectionSource] = useState(DETECTION_SOURCES[0]);
  const [newNotes, setNewNotes] = useState("");
  const [newTags, setNewTags] = useState("");
  const [newAssignee, setNewAssignee] = useState("");
  const [selectedAlertIds, setSelectedAlertIds] = useState<string[]>([]);
  const [formError, setFormError] = useState<string | null>(null);
  const [creating, setCreating] = useState(false);

  const canWrite =
    isDemoMode ||
    (Boolean(accessToken) &&
      (activeRole === "administrator" || activeRole === "soc_analyst"));

  const isNoOrganization =
    backendStatus === "no_organization" ||
    Boolean(apiError?.toLowerCase().includes("does not belong to any organization"));

  const readOnlyReason = useMemo(() => {
    if (canWrite) return null;
    if (isLiveAuthenticated && !activeRole) {
      if (isNoOrganization) {
        return "Your account is authenticated and the FastAPI API is connected, but you do not belong to any organization yet. Accept an administrator invitation or create an isolated workspace on Organization Onboarding.";
      }
      if (backendStatus === "database_unavailable") {
        return `Backend API is reachable, but the database is unavailable (${backendError ?? "database unreachable"}). Verify Render DATABASE_URL points to Supabase Cloud PostgreSQL.`;
      }
      if (backendStatus === "unauthorized") {
        return `Backend rejected the Supabase JWT (${backendError ?? "401 Unauthorized"}). Verify SUPABASE_URL and signing configuration on the backend, then sign in again.`;
      }
      if (backendStatus === "sync_conflict") {
        return `Authenticated user is missing from database auth.users (${backendError ?? "409 Conflict"}). Point Render DATABASE_URL to the matching Supabase project.`;
      }
      return "Backend API is unreachable or blocked by CORS (API: Standby), so live organization permissions could not be verified. Check Render CORS_ORIGINS includes this frontend origin and NEXT_PUBLIC_API_URL is set correctly — or switch to an isolated Demo Mode session to create synthetic incidents.";
    }
    if (activeRole === "viewer") {
      return "Read-only Viewer role: creating incidents requires SOC Analyst or Administrator permissions.";
    }
    return "Authentication is required to create live incidents. Sign in as an authorized SOC Analyst/Administrator or continue in Demo Mode.";
  }, [
    activeRole,
    backendError,
    backendStatus,
    canWrite,
    isLiveAuthenticated,
    isNoOrganization,
  ]);

  const loadIncidents = useCallback(async () => {
    if (!isLiveAuthenticated || !accessToken) {
      setIncidents(loadCombinedDemoIncidents());
      setAlerts(PHASE5_DEMO_ALERTS);
      setApiError(null);
      return;
    }

    setLoading(true);
    setApiError(null);
    const isSyntheticParam =
      datasetFilter === "all" ? undefined : datasetFilter === "synthetic";
    const [incRes, metricsRes, alertsRes, membersRes, assetsRes] = await Promise.all([
      fetchIncidentsApi(
        accessToken,
        {
          q: query || undefined,
          severity: severityFilter,
          status: statusFilter,
          is_synthetic: isSyntheticParam,
        },
        activeOrgId
      ),
      fetchIncidentMetricsApi(accessToken, activeOrgId),
      fetchAlertsApi(accessToken, {}, activeOrgId),
      fetchOrganizationMembers(accessToken, activeOrgId),
      fetchAssetsApi(accessToken, activeOrgId),
    ]);

    if (!incRes.ok) {
      setIncidents([]);
      setMetrics(null);
      setApiError(
        incRes.error ??
          "Unable to connect to the CyberSentinel backend API. Live incidents cannot be loaded."
      );
    } else if (incRes.data) {
      setIncidents(incRes.data);
    }

    if (metricsRes.ok && metricsRes.data) {
      setMetrics(metricsRes.data);
    } else if (!incRes.ok) {
      setMetrics(null);
    }

    if (alertsRes.ok && alertsRes.data) setAlerts(alertsRes.data);
    if (membersRes.ok && membersRes.data) setMembers(membersRes.data);
    if (assetsRes.ok && assetsRes.data) setAssets(assetsRes.data);
    setLoading(false);
  }, [
    accessToken,
    activeOrgId,
    datasetFilter,
    isLiveAuthenticated,
    query,
    severityFilter,
    statusFilter,
  ]);

  useEffect(() => {
    const id = requestAnimationFrame(() => {
      void loadIncidents();
    });
    return () => cancelAnimationFrame(id);
  }, [loadIncidents]);

  // Support "Create Incident from Alert" pre-fill via query params from /dashboard/alerts
  useEffect(() => {
    const shouldOpen = searchParams.get("create") === "1";
    if (!shouldOpen || !canWrite) return;

    const alertId = searchParams.get("alertId");
    const prefillTitle = searchParams.get("title");
    const prefillSev = searchParams.get("severity");
    const prefillSource = searchParams.get("source");

    const id = requestAnimationFrame(() => {
      if (prefillTitle) setNewTitle(prefillTitle.slice(0, 255));
      if (
        prefillSev === "low" ||
        prefillSev === "medium" ||
        prefillSev === "high" ||
        prefillSev === "critical"
      ) {
        setNewSeverity(prefillSev);
      }
      if (prefillSource) {
        const lower = prefillSource.toLowerCase();
        if (lower.includes("wazuh")) setNewDetectionSource("Wazuh SIEM");
        else if (lower.includes("snort")) setNewDetectionSource("Snort IDS");
        else if (lower.includes("windows")) setNewDetectionSource("Windows Event");
        else if (lower.includes("linux")) setNewDetectionSource("Linux Auth");
        else if (lower.includes("ml")) setNewDetectionSource("ML Anomaly Engine");
      }
      if (alertId) setSelectedAlertIds([alertId]);
      setFormError(null);
      setCreateOpen(true);
    });
    return () => cancelAnimationFrame(id);
  }, [canWrite, searchParams]);

  const displayedIncidents = useMemo(() => {
    if (isLiveAuthenticated) return incidents;
    return incidents.filter((inc) => {
      if (datasetFilter === "live" && inc.is_synthetic) return false;
      if (datasetFilter === "synthetic" && !inc.is_synthetic) return false;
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
  }, [
    datasetFilter,
    incidents,
    isLiveAuthenticated,
    query,
    severityFilter,
    statusFilter,
  ]);

  const useServerMetrics = Boolean(metrics && datasetFilter === "all");

  const chartStatusData = useMemo(() => {
    const source = isLiveAuthenticated ? incidents : displayedIncidents;
    return LIFECYCLE_STAGES.map((stage) => {
      const count = useServerMetrics
        ? (metrics?.by_status[stage.key] ?? 0)
        : source.filter((i) => i.status === stage.key).length;
      const shortStage =
        stage.key === "containment_proposed" ? "Containment" : stage.label;
      return {
        stage: shortStage,
        fullStage: stage.label,
        count,
        fill: stage.color,
      };
    });
  }, [displayedIncidents, incidents, isLiveAuthenticated, metrics, useServerMetrics]);

  const severityChartData = useMemo(() => {
    const source = isLiveAuthenticated ? incidents : displayedIncidents;
    const severities: Array<{ key: string; label: string; fill: string }> = [
      { key: "critical", label: "Critical", fill: "#EF4444" },
      { key: "high", label: "High", fill: "#F59E0B" },
      { key: "medium", label: "Medium", fill: "#6366F1" },
      { key: "low", label: "Low", fill: "#00D9FF" },
    ];
    return severities.map((s) => ({
      severity: s.label,
      count: useServerMetrics
        ? (metrics?.by_severity[s.key] ?? 0)
        : source.filter((i) => i.severity === s.key).length,
      fill: s.fill,
    }));
  }, [displayedIncidents, incidents, isLiveAuthenticated, metrics, useServerMetrics]);

  const summaryCounts = useMemo(() => {
    const source = isLiveAuthenticated ? incidents : displayedIncidents;
    const active = source.filter(
      (i) => !["resolved", "closed"].includes(i.status)
    ).length;
    const containment = source.filter((i) => i.status === "containment_proposed").length;
    const resolved = source.filter((i) =>
      ["resolved", "closed"].includes(i.status)
    ).length;
    return {
      total: useServerMetrics ? (metrics?.total ?? source.length) : source.length,
      active,
      containment,
      resolved,
      simulatedContainments: useServerMetrics
        ? (metrics?.simulated_containments_count ?? 0)
        : isLiveAuthenticated
          ? containment
          : source.length > 0
            ? Math.max(containment, 1)
            : 0,
    };
  }, [displayedIncidents, incidents, isLiveAuthenticated, metrics, useServerMetrics]);

  const toggleAlertSelection = (id: string) => {
    setSelectedAlertIds((prev) =>
      prev.includes(id) ? prev.filter((item) => item !== id) : [...prev, id]
    );
  };

  const resetForm = () => {
    setNewTitle("");
    setNewSummary("");
    setNewSeverity("high");
    setNewCategory(INCIDENT_CATEGORIES[0]);
    setNewAsset("");
    setNewDetectionSource(DETECTION_SOURCES[0]);
    setNewNotes("");
    setNewTags("");
    setNewAssignee("");
    setSelectedAlertIds([]);
    setFormError(null);
  };

  const handleCreateIncident = async () => {
    setFormError(null);
    if (!canWrite) {
      const msg = readOnlyReason ?? "You do not have permission to create incidents.";
      setFormError(msg);
      toast.error(msg);
      return;
    }

    if (newTitle.trim().length < 3) {
      const msg = "Please enter an incident title (minimum 3 characters).";
      setFormError(msg);
      toast.error(msg);
      return;
    }

    const parsedTags = newTags
      .split(",")
      .map((t) => t.trim())
      .filter((t) => t.length > 0)
      .slice(0, 20);

    setCreating(true);

    if (isDemoMode || !accessToken) {
      const maxExisting = incidents.reduce((max, inc) => {
        const match = inc.case_number.match(/(\d+)$/);
        return match ? Math.max(max, Number(match[1])) : max;
      }, 42);
      const caseNum = `INC-${new Date().getUTCFullYear()}-${String(maxExisting + 1).padStart(4, "0")}`;
      const nowIso = new Date().toISOString();
      const createdId = `demo-inc-${Date.now()}`;
      const newRec: IncidentRecord = {
        id: createdId,
        organization_id: "11111111-1111-4111-8111-111111111111",
        case_number: caseNum,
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
        created_at: nowIso,
        updated_at: nowIso,
      };
      saveStoredDemoIncident(newRec, {
        category: newCategory,
        affected_asset: newAsset.trim() || undefined,
        detection_source: newDetectionSource,
        investigation_notes: newNotes.trim() || undefined,
        tags: parsedTags,
      });
      setIncidents((prev) => [newRec, ...prev]);
      setLastCreated(newRec);
      setCreating(false);
      setCreateOpen(false);
      resetForm();
      toast.success(`Created incident ${newRec.case_number} (Demo Mode)`, {
        action: {
          label: "Open Case",
          onClick: () => router.push(`/dashboard/incidents/${newRec.id}`),
        },
      });
      return;
    }

    const res = await createIncidentApi(
      accessToken,
      {
        title: newTitle.trim(),
        summary: newSummary.trim() || undefined,
        severity: newSeverity,
        category: newCategory,
        affected_asset: newAsset.trim() || undefined,
        detection_source: newDetectionSource,
        investigation_notes: newNotes.trim() || undefined,
        tags: parsedTags,
        assigned_to: newAssignee || undefined,
        alert_ids: selectedAlertIds,
      },
      activeOrgId
    );
    setCreating(false);

    if (!res.ok || !res.data) {
      const errMsg =
        res.error ??
        "Backend API unavailable — incident was NOT saved. Verify API connectivity and try again.";
      setFormError(errMsg);
      toast.error(errMsg);
      return;
    }

    const createdCase = res.data;
    setLastCreated(createdCase);
    toast.success(`Created incident ${createdCase.case_number}`, {
      action: {
        label: "Open Case",
        onClick: () => router.push(`/dashboard/incidents/${createdCase.id}`),
      },
    });
    setCreateOpen(false);
    resetForm();
    await loadIncidents();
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

        <Button
          size="sm"
          disabled={!canWrite}
          onClick={() => {
            setFormError(null);
            setCreateOpen(true);
          }}
          title={readOnlyReason ?? "Create a new incident case"}
          className={
            canWrite
              ? "bg-[#00D9FF] font-semibold text-[#070B14] hover:bg-[#00D9FF]/90 sm:w-auto"
              : "sm:w-auto"
          }
        >
          {canWrite ? <Plus className="size-4" /> : <Lock className="size-3.5" />}
          Create Incident
        </Button>
      </div>

      {readOnlyReason && (
        <div
          role="status"
          className="flex flex-wrap items-start justify-between gap-2.5 rounded-lg border border-amber-500/40 bg-amber-500/10 px-3.5 py-2.5 text-xs text-amber-400"
        >
          <div className="flex min-w-0 flex-1 items-start gap-2.5">
            <Lock className="mt-0.5 size-4 shrink-0" />
            <div className="min-w-0 flex-1 space-y-1">
              <p className="font-medium">Incident creation is currently unavailable.</p>
              <p className="text-amber-300/90">{readOnlyReason}</p>
            </div>
          </div>
          {isLiveAuthenticated && !activeRole && (
            <div className="flex flex-wrap items-center gap-2">
              {isNoOrganization && (
                <Button
                  asChild
                  size="xs"
                  className="bg-[#00D9FF] font-semibold text-[#070B14] hover:bg-[#00D9FF]/90"
                >
                  <Link href="/dashboard/onboarding">Set Up Organization</Link>
                </Button>
              )}
              {typeof switchToDemoMode === "function" && (
                <Button
                  size="xs"
                  variant="outline"
                  onClick={async () => {
                    await switchToDemoMode();
                    toast.info("Switched to isolated Demo Mode", {
                      description:
                        "Live session signed out. Synthetic incidents are stored separately.",
                    });
                  }}
                  className="border-amber-500/40 text-amber-300 hover:bg-amber-500/10"
                >
                  <FlaskConical className="size-3" />
                  Switch to Demo Mode
                </Button>
              )}
            </div>
          )}
        </div>
      )}

      {apiError && isLiveAuthenticated && !isNoOrganization && (
        <div
          role="alert"
          className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-red-500/40 bg-red-500/10 px-3.5 py-2.5 text-xs text-red-400"
        >
          <div className="flex items-start gap-2">
            <AlertTriangle className="mt-0.5 size-4 shrink-0" />
            <span>
              <strong>Backend Connection Error:</strong> {apiError}
            </span>
          </div>
          <Button
            size="xs"
            variant="outline"
            onClick={() => void loadIncidents()}
            className="border-red-500/40 text-red-300 hover:bg-red-500/10"
          >
            <RefreshCw className="size-3" />
            Retry
          </Button>
        </div>
      )}

      {lastCreated && (
        <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-emerald-500/40 bg-emerald-500/10 px-3.5 py-2.5 text-xs text-emerald-400">
          <div className="flex items-center gap-2">
            <CheckCircle2 className="size-4 shrink-0" />
            <span>
              Incident <strong className="font-mono">{lastCreated.case_number}</strong>{" "}
              created in <strong>New</strong> stage
              {lastCreated.is_synthetic
                ? " (Demo Mode — isolated synthetic record)."
                : "."}
            </span>
          </div>
          <Button asChild size="xs" variant="outline">
            <Link href={`/dashboard/incidents/${lastCreated.id}`}>
              Open Case
              <ArrowRight className="size-3" />
            </Link>
          </Button>
        </div>
      )}

      {isDemoMode && (
        <div className="flex items-center gap-2 rounded-lg border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-xs text-amber-500">
          <FlaskConical className="size-4 shrink-0" />
          <span>
            <strong>Demo Mode Active:</strong> Showing isolated synthetic incident cases
            stored separately in browser Demo storage. Containment actions remain
            simulated by default.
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
              Case distribution across all 6 response stages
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
                  width={56}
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
                aria-label="Filter incidents by dataset"
                value={datasetFilter}
                onChange={(e) =>
                  setDatasetFilter(e.target.value as "all" | "live" | "synthetic")
                }
                className="border-input bg-background h-9 rounded-md border px-2.5 text-xs"
              >
                <option value="all">All Datasets</option>
                <option value="live">Live Only</option>
                <option value="synthetic">Synthetic Demo</option>
              </select>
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
                      {apiError
                        ? "Unable to load live incident cases while backend is unreachable."
                        : "No incident cases match the selected filters."}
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
      <Dialog
        open={createOpen}
        onOpenChange={(open) => {
          setCreateOpen(open);
          if (!open) setFormError(null);
        }}
      >
        <DialogContent className="max-h-[90vh] max-w-xl overflow-x-hidden overflow-y-auto">
          <DialogHeader className="min-w-0 pr-6 text-left">
            <DialogTitle className="font-heading flex items-center gap-2 text-base">
              <ShieldCheck className="size-4 shrink-0 text-[#00D9FF]" />
              Create Incident Case
            </DialogTitle>
            <DialogDescription className="text-xs">
              Initializes a tracked case in <strong>New</strong> stage with timeline and
              immutable audit logging.{" "}
              {isDemoMode
                ? "Demo Mode stores isolated synthetic incidents separately."
                : "Persisted directly to your organization database."}
            </DialogDescription>
          </DialogHeader>

          <div className="min-w-0 space-y-3">
            {formError && (
              <div
                role="alert"
                className="flex items-start gap-2 rounded-md border border-red-500/40 bg-red-500/10 px-3 py-2 text-xs text-red-400"
              >
                <AlertTriangle className="mt-0.5 size-3.5 shrink-0" />
                <span>{formError}</span>
              </div>
            )}

            <div className="flex flex-wrap items-center justify-between gap-2 rounded-md border px-3 py-2 text-xs">
              <span className="text-muted-foreground">Initial Incident Status</span>
              <Badge variant="destructive" className="font-mono text-[10px] uppercase">
                New
              </Badge>
            </div>

            <div className="min-w-0 space-y-1">
              <label htmlFor="inc-title" className="text-xs font-medium">
                Incident Title <span className="text-red-400">*</span>
              </label>
              <Input
                id="inc-title"
                value={newTitle}
                onChange={(e) => {
                  setNewTitle(e.target.value);
                  if (formError) setFormError(null);
                }}
                placeholder="e.g., Unusual outbound data transfer from test-ubuntu"
                className="w-full min-w-0"
              />
            </div>

            <div className="min-w-0 space-y-1">
              <label htmlFor="inc-desc" className="text-xs font-medium">
                Incident Description
              </label>
              <textarea
                id="inc-desc"
                rows={3}
                value={newSummary}
                onChange={(e) => setNewSummary(e.target.value)}
                placeholder="Scope, impacted systems, observed behavior, and initial triage summary..."
                className="border-input bg-background w-full min-w-0 rounded-md border p-2 text-xs"
              />
            </div>

            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <div className="min-w-0 space-y-1">
                <label htmlFor="inc-severity" className="text-xs font-medium">
                  Severity
                </label>
                <select
                  id="inc-severity"
                  value={newSeverity}
                  onChange={(e) =>
                    setNewSeverity(
                      e.target.value as "low" | "medium" | "high" | "critical"
                    )
                  }
                  className="border-input bg-background h-9 w-full min-w-0 rounded-md border px-2.5 text-xs leading-normal"
                >
                  <option value="low">Low</option>
                  <option value="medium">Medium</option>
                  <option value="high">High</option>
                  <option value="critical">Critical</option>
                </select>
              </div>
              <div className="min-w-0 space-y-1">
                <label htmlFor="inc-category" className="text-xs font-medium">
                  Incident Category
                </label>
                <select
                  id="inc-category"
                  value={newCategory}
                  onChange={(e) => setNewCategory(e.target.value)}
                  className="border-input bg-background h-9 w-full min-w-0 rounded-md border px-2.5 text-xs leading-normal"
                >
                  {INCIDENT_CATEGORIES.map((cat) => (
                    <option key={cat} value={cat}>
                      {cat}
                    </option>
                  ))}
                </select>
              </div>
            </div>

            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <div className="min-w-0 space-y-1">
                <label htmlFor="inc-asset" className="text-xs font-medium">
                  Affected Endpoint / Asset
                </label>
                <Input
                  id="inc-asset"
                  list="inc-asset-suggestions"
                  value={newAsset}
                  onChange={(e) => setNewAsset(e.target.value)}
                  placeholder="e.g., test-ubuntu (192.0.2.10)"
                  className="w-full min-w-0"
                />
                <datalist id="inc-asset-suggestions">
                  {(assets.length > 0
                    ? assets.map((a) => `${a.hostname} (${a.ip_address})`)
                    : DEMO_ASSET_OPTIONS
                  ).map((opt) => (
                    <option key={opt} value={opt} />
                  ))}
                </datalist>
              </div>
              <div className="min-w-0 space-y-1">
                <label htmlFor="inc-source" className="text-xs font-medium">
                  Detection Source
                </label>
                <select
                  id="inc-source"
                  value={newDetectionSource}
                  onChange={(e) => setNewDetectionSource(e.target.value)}
                  className="border-input bg-background h-9 w-full min-w-0 rounded-md border px-2.5 text-xs leading-normal"
                >
                  {DETECTION_SOURCES.map((src) => (
                    <option key={src} value={src}>
                      {src}
                    </option>
                  ))}
                </select>
              </div>
            </div>

            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <div className="min-w-0 space-y-1">
                <label htmlFor="inc-assignee" className="text-xs font-medium">
                  Assign SOC Analyst
                </label>
                <select
                  id="inc-assignee"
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
              <div className="min-w-0 space-y-1">
                <label htmlFor="inc-tags" className="text-xs font-medium">
                  Tags (comma-separated)
                </label>
                <Input
                  id="inc-tags"
                  value={newTags}
                  onChange={(e) => setNewTags(e.target.value)}
                  placeholder="ssh, brute-force, lab"
                  className="w-full min-w-0"
                />
              </div>
            </div>

            <div className="min-w-0 space-y-1">
              <label htmlFor="inc-notes" className="text-xs font-medium">
                Initial Investigation Notes
              </label>
              <textarea
                id="inc-notes"
                rows={2}
                value={newNotes}
                onChange={(e) => setNewNotes(e.target.value)}
                placeholder="Initial analyst observations, log references, containment thoughts..."
                className="border-input bg-background w-full min-w-0 rounded-md border p-2 text-xs"
              />
            </div>

            {alerts.length > 0 && (
              <div className="min-w-0 space-y-1.5">
                <label className="text-xs font-medium">
                  Related Security Alerts (Optional)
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
                className="bg-[#00D9FF] font-semibold text-[#070B14] hover:bg-[#00D9FF]/90"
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

export default function IncidentsPage() {
  return (
    <Suspense
      fallback={
        <div className="text-muted-foreground p-6 text-xs">
          Loading incident response workspace...
        </div>
      }
    >
      <IncidentsPageContent />
    </Suspense>
  );
}
