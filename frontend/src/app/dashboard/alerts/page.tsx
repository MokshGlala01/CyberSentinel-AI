"use client";

import { useRouter } from "next/navigation";
import { useCallback, useEffect, useMemo, useState } from "react";
import {
  Activity,
  CheckCircle2,
  Eye,
  FlaskConical,
  Play,
  Plus,
  Search,
  Settings2,
  ShieldAlert,
  SlidersHorizontal,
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
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import type { SeverityLevel } from "@/data/demo-soc-data";
import { PHASE5_DEMO_ALERTS, PHASE5_DEMO_RULES } from "@/data/phase5-demo-data";
import {
  createCorrelationRuleApi,
  escalateAlertToIncidentApi,
  evaluateCorrelationApi,
  fetchAlertDetailApi,
  fetchAlertsApi,
  fetchCorrelationRulesApi,
  fetchOrganizationMembers,
  updateAlertApi,
  updateCorrelationRuleApi,
  type AlertDetailRecord,
  type AlertRecord,
  type CorrelationRuleRecord,
  type CorrelationRuleType,
  type DatasetMode,
  type OrganizationMemberRecord,
} from "@/lib/api";

function toSeverityLevel(sev: string): SeverityLevel {
  const s = sev.toLowerCase();
  if (s === "critical" || s === "high" || s === "medium" || s === "low" || s === "info") {
    return s;
  }
  return "info";
}

const RULE_TYPE_LABELS: Record<CorrelationRuleType, string> = {
  failed_auth: "Multiple Failed Auth",
  repeated_source: "Repeated Source Events",
  file_integrity: "File Integrity Changes",
  high_severity_sensor: "High-Severity Sensor",
  endpoint_suspicious: "Endpoint Suspicious Activity",
};

export default function AlertsPage() {
  const router = useRouter();
  const { accessToken, activeOrgId, activeRole, isDemoMode, user } = useAuth();

  const [alerts, setAlerts] = useState<AlertRecord[]>(PHASE5_DEMO_ALERTS);
  const [rules, setRules] = useState<CorrelationRuleRecord[]>(PHASE5_DEMO_RULES);
  const [members, setMembers] = useState<OrganizationMemberRecord[]>([]);
  const [loading, setLoading] = useState(false);

  // Search & filters
  const [query, setQuery] = useState("");
  const [severityFilter, setSeverityFilter] = useState("all");
  const [statusFilter, setStatusFilter] = useState("all");
  const [datasetFilter, setDatasetFilter] = useState<"all" | "real" | "synthetic">("all");
  const [evalMode, setEvalMode] = useState<DatasetMode>("synthetic");
  const [evaluating, setEvaluating] = useState(false);

  // Selected alert inspection modal
  const [selectedAlert, setSelectedAlert] = useState<AlertDetailRecord | null>(null);
  const [notesDraft, setNotesDraft] = useState("");
  const [fpReasonDraft, setFpReasonDraft] = useState("");
  const [assigneeDraft, setAssigneeDraft] = useState("");
  const [savingAlert, setSavingAlert] = useState(false);

  // Rule creation/edit dialogs
  const [createRuleOpen, setCreateRuleOpen] = useState(false);
  const [editingRule, setEditingRule] = useState<CorrelationRuleRecord | null>(null);
  const [ruleFormName, setRuleFormName] = useState("");
  const [ruleFormDesc, setRuleFormDesc] = useState("");
  const [ruleFormType, setRuleFormType] = useState<CorrelationRuleType>("failed_auth");
  const [ruleFormThreshold, setRuleFormThreshold] = useState(3);
  const [ruleFormWindow, setRuleFormWindow] = useState(300);
  const [ruleFormCooldown, setRuleFormCooldown] = useState(300);
  const [ruleFormSeverity, setRuleFormSeverity] = useState<
    "info" | "low" | "medium" | "high" | "critical"
  >("high");
  const [ruleFormAutoIncident, setRuleFormAutoIncident] = useState(true);
  const [savingRule, setSavingRule] = useState(false);

  const canWrite =
    isDemoMode ||
    (Boolean(accessToken) &&
      (activeRole === "administrator" || activeRole === "soc_analyst"));

  const loadWorkspace = useCallback(async () => {
    if (isDemoMode || !accessToken) {
      return;
    }
    setLoading(true);
    const [alertsRes, rulesRes, membersRes] = await Promise.all([
      fetchAlertsApi(
        accessToken,
        {
          q: query || undefined,
          severity: severityFilter,
          status: statusFilter,
          is_synthetic:
            datasetFilter === "all" ? undefined : datasetFilter === "synthetic",
        },
        activeOrgId
      ),
      fetchCorrelationRulesApi(accessToken, activeOrgId),
      fetchOrganizationMembers(accessToken, activeOrgId),
    ]);

    if (alertsRes.ok && alertsRes.data) {
      setAlerts(alertsRes.data);
    }
    if (rulesRes.ok && rulesRes.data) {
      setRules(rulesRes.data);
    }
    if (membersRes.ok && membersRes.data) {
      setMembers(membersRes.data);
    }
    setLoading(false);
  }, [
    accessToken,
    activeOrgId,
    datasetFilter,
    isDemoMode,
    query,
    severityFilter,
    statusFilter,
  ]);

  useEffect(() => {
    const id = requestAnimationFrame(() => {
      void loadWorkspace();
    });
    return () => cancelAnimationFrame(id);
  }, [loadWorkspace]);

  const displayedAlerts = useMemo(() => {
    if (!isDemoMode && accessToken) return alerts;
    return alerts.filter((a) => {
      if (severityFilter !== "all" && a.severity !== severityFilter) return false;
      if (statusFilter !== "all" && a.status !== statusFilter) return false;
      if (datasetFilter === "synthetic" && !a.is_synthetic) return false;
      if (datasetFilter === "real" && a.is_synthetic) return false;
      if (query.trim()) {
        const needle = query.trim().toLowerCase();
        const hit =
          a.title.toLowerCase().includes(needle) ||
          (a.description ?? "").toLowerCase().includes(needle) ||
          a.alert_category.toLowerCase().includes(needle) ||
          a.source.toLowerCase().includes(needle);
        if (!hit) return false;
      }
      return true;
    });
  }, [
    accessToken,
    alerts,
    datasetFilter,
    isDemoMode,
    query,
    severityFilter,
    statusFilter,
  ]);

  const summary = useMemo(() => {
    const total = displayedAlerts.length;
    const criticalOrHigh = displayedAlerts.filter(
      (a) => (a.severity === "critical" || a.severity === "high") && !a.is_false_positive
    ).length;
    const openNew = displayedAlerts.filter((a) => a.status === "new").length;
    const falsePos = displayedAlerts.filter(
      (a) => a.is_false_positive || a.status === "false_positive"
    ).length;
    return { total, criticalOrHigh, openNew, falsePos };
  }, [displayedAlerts]);

  const handleRunCorrelation = async () => {
    setEvaluating(true);
    if (isDemoMode || !accessToken) {
      setEvaluating(false);
      toast.success(
        `Simulated correlation evaluated 5 rules (${evalMode} dataset): 0 new alerts, 2 deduplicated within cooldown window.`
      );
      return;
    }
    const res = await evaluateCorrelationApi(
      accessToken,
      { dataset_mode: evalMode },
      activeOrgId
    );
    setEvaluating(false);
    if (!res.ok || !res.data) {
      toast.error(res.error ?? "Correlation run failed");
      return;
    }
    toast.success(
      `Evaluated ${res.data.evaluated_events} ${evalMode} event(s): ${res.data.alerts_created} alert(s) created, ${res.data.alerts_deduplicated + res.data.cooldown_suppressed} deduplicated, ${res.data.incidents_auto_created} incident(s) auto-created.`
    );
    await loadWorkspace();
  };

  const openAlertInspection = async (alert: AlertRecord) => {
    setNotesDraft(alert.analyst_notes ?? "");
    setFpReasonDraft(alert.false_positive_reason ?? "");
    setAssigneeDraft(alert.assigned_to ?? "");

    if (isDemoMode || !accessToken) {
      setSelectedAlert({
        ...alert,
        rule_name: rules.find((r) => r.id === alert.rule_id)?.name ?? "Correlation Rule",
        linked_events: alert.linked_event_ids.map((eid, idx) => ({
          id: eid,
          timestamp: alert.detected_at,
          source: alert.source,
          hostname: "test-ubuntu",
          source_ip: idx % 2 === 0 ? "192.0.2.10" : "198.51.100.25",
          destination_ip: "192.0.2.50",
          event_category: alert.alert_category,
          severity: alert.severity,
          description: `Correlated synthetic demonstration event ${eid}`,
          is_synthetic: alert.is_synthetic,
        })),
        linked_incidents: [],
      });
      return;
    }

    const detail = await fetchAlertDetailApi(accessToken, alert.id, activeOrgId);
    if (!detail.ok || !detail.data) {
      toast.error(detail.error ?? "Failed to load alert details");
      return;
    }
    setSelectedAlert(detail.data);
  };

  const handleQuickAlertUpdate = async (
    alert: AlertRecord,
    patch: {
      status?: string;
      assigned_to?: string | null;
      unassign?: boolean;
      analyst_notes?: string;
      is_false_positive?: boolean;
      false_positive_reason?: string;
    },
    successMsg: string
  ) => {
    if (isDemoMode || !accessToken) {
      setAlerts((prev) =>
        prev.map((a) => {
          if (a.id !== alert.id) return a;
          const nextFp =
            patch.is_false_positive !== undefined
              ? patch.is_false_positive
              : patch.status === "false_positive"
                ? true
                : a.is_false_positive;
          return {
            ...a,
            status:
              patch.status ?? (patch.is_false_positive ? "false_positive" : a.status),
            is_false_positive: nextFp,
            false_positive_reason: patch.false_positive_reason ?? a.false_positive_reason,
            analyst_notes: patch.analyst_notes ?? a.analyst_notes,
            assigned_to: patch.unassign
              ? null
              : patch.assigned_to !== undefined
                ? patch.assigned_to
                : a.assigned_to,
            assigned_to_name: patch.unassign
              ? null
              : patch.assigned_to
                ? "SOC Analyst (Demo)"
                : a.assigned_to_name,
          };
        })
      );
      toast.success(`${successMsg} (Demo Mode)`);
      return;
    }

    setSavingAlert(true);
    const res = await updateAlertApi(accessToken, alert.id, patch, activeOrgId);
    setSavingAlert(false);
    if (!res.ok || !res.data) {
      toast.error(res.error ?? "Unable to update alert");
      return;
    }
    toast.success(successMsg);
    await loadWorkspace();
    if (selectedAlert?.id === alert.id) {
      await openAlertInspection(res.data);
    }
  };

  const handleCreateIncidentFromAlert = (alert: AlertRecord) => {
    const params = new URLSearchParams({
      create: "1",
      alertId: alert.id,
      title: alert.title,
      severity:
        alert.severity === "critical" ||
        alert.severity === "high" ||
        alert.severity === "medium" ||
        alert.severity === "low"
          ? alert.severity
          : "high",
      source: alert.source,
    });
    router.push(`/dashboard/incidents?${params.toString()}`);
  };

  const handleEscalateToIncident = async (alert: AlertRecord) => {
    if (isDemoMode || !accessToken) {
      toast.success("Escalated alert to Incident INC-2026-0041 (Demo Mode)");
      router.push("/dashboard/incidents/99999999-0001-4000-8000-000000000001");
      return;
    }
    const res = await escalateAlertToIncidentApi(accessToken, alert.id, {}, activeOrgId);
    if (!res.ok || !res.data) {
      toast.error(res.error ?? "Unable to escalate alert");
      return;
    }
    toast.success(`Escalated into Incident ${res.data.case_number}`);
    router.push(`/dashboard/incidents/${res.data.id}`);
  };

  const openEditRuleDialog = (rule: CorrelationRuleRecord) => {
    setEditingRule(rule);
    setRuleFormName(rule.name);
    setRuleFormDesc(rule.description ?? "");
    setRuleFormType(rule.rule_type);
    setRuleFormThreshold(rule.threshold);
    setRuleFormWindow(rule.time_window_seconds);
    setRuleFormCooldown(rule.cooldown_seconds);
    setRuleFormSeverity(rule.severity);
    setRuleFormAutoIncident(rule.auto_create_incident);
  };

  const openCreateRuleDialog = () => {
    setEditingRule(null);
    setRuleFormName("");
    setRuleFormDesc("");
    setRuleFormType("failed_auth");
    setRuleFormThreshold(3);
    setRuleFormWindow(300);
    setRuleFormCooldown(300);
    setRuleFormSeverity("high");
    setRuleFormAutoIncident(true);
    setCreateRuleOpen(true);
  };

  const handleSaveRule = async () => {
    if (!ruleFormName.trim()) {
      toast.error("Rule name is required.");
      return;
    }
    setSavingRule(true);

    if (isDemoMode || !accessToken) {
      if (editingRule) {
        setRules((prev) =>
          prev.map((r) =>
            r.id === editingRule.id
              ? {
                  ...r,
                  name: ruleFormName.trim(),
                  description: ruleFormDesc.trim() || null,
                  threshold: ruleFormThreshold,
                  time_window_seconds: ruleFormWindow,
                  cooldown_seconds: ruleFormCooldown,
                  severity: ruleFormSeverity,
                  auto_create_incident: ruleFormAutoIncident,
                  version: r.version + 1,
                }
              : r
          )
        );
        toast.success(`Updated rule to v${editingRule.version + 1} (Demo Mode)`);
      } else {
        setRules((prev) => [
          {
            id: `demo-rule-${Date.now()}`,
            organization_id: "11111111-1111-4111-8111-111111111111",
            name: ruleFormName.trim(),
            description: ruleFormDesc.trim() || null,
            rule_type: ruleFormType,
            threshold: ruleFormThreshold,
            time_window_seconds: ruleFormWindow,
            cooldown_seconds: ruleFormCooldown,
            severity: ruleFormSeverity,
            mitre_technique: null,
            version: 1,
            is_enabled: true,
            auto_create_incident: ruleFormAutoIncident,
            incident_severity: ruleFormSeverity === "info" ? "low" : ruleFormSeverity,
            playbook_key: "suspicious_authentication",
            rule_query: {},
            last_triggered_at: null,
            created_at: new Date().toISOString(),
            updated_at: new Date().toISOString(),
          },
          ...prev,
        ]);
        toast.success("Created custom correlation rule v1 (Demo Mode)");
      }
      setSavingRule(false);
      setEditingRule(null);
      setCreateRuleOpen(false);
      return;
    }

    if (editingRule) {
      const res = await updateCorrelationRuleApi(
        accessToken,
        editingRule.id,
        {
          name: ruleFormName.trim(),
          description: ruleFormDesc.trim() || undefined,
          threshold: ruleFormThreshold,
          time_window_seconds: ruleFormWindow,
          cooldown_seconds: ruleFormCooldown,
          severity: ruleFormSeverity,
          auto_create_incident: ruleFormAutoIncident,
        },
        activeOrgId
      );
      setSavingRule(false);
      if (!res.ok || !res.data) {
        toast.error(res.error ?? "Failed to update rule");
        return;
      }
      toast.success(`Rule updated to v${res.data.version}`);
      setEditingRule(null);
    } else {
      const res = await createCorrelationRuleApi(
        accessToken,
        {
          name: ruleFormName.trim(),
          description: ruleFormDesc.trim() || undefined,
          rule_type: ruleFormType,
          threshold: ruleFormThreshold,
          time_window_seconds: ruleFormWindow,
          cooldown_seconds: ruleFormCooldown,
          severity: ruleFormSeverity,
          is_enabled: true,
          auto_create_incident: ruleFormAutoIncident,
          incident_severity: ruleFormSeverity === "info" ? "low" : ruleFormSeverity,
          playbook_key: "suspicious_authentication",
        },
        activeOrgId
      );
      setSavingRule(false);
      if (!res.ok || !res.data) {
        toast.error(res.error ?? "Failed to create rule");
        return;
      }
      toast.success(`Created correlation rule '${res.data.name}' (v1)`);
      setCreateRuleOpen(false);
    }
    await loadWorkspace();
  };

  const handleToggleRuleEnabled = async (rule: CorrelationRuleRecord) => {
    if (isDemoMode || !accessToken) {
      setRules((prev) =>
        prev.map((r) =>
          r.id === rule.id
            ? { ...r, is_enabled: !r.is_enabled, version: r.version + 1 }
            : r
        )
      );
      toast.success(
        `Rule '${rule.name}' ${rule.is_enabled ? "disabled" : "enabled"} (v${rule.version + 1}) (Demo Mode)`
      );
      return;
    }
    const res = await updateCorrelationRuleApi(
      accessToken,
      rule.id,
      { is_enabled: !rule.is_enabled },
      activeOrgId
    );
    if (!res.ok || !res.data) {
      toast.error(res.error ?? "Unable to toggle rule");
      return;
    }
    toast.success(
      `Rule ${res.data.is_enabled ? "enabled" : "disabled"} (v${res.data.version})`
    );
    await loadWorkspace();
  };

  return (
    <div className="space-y-6">
      {/* Header + Correlation Trigger */}
      <div className="flex flex-col justify-between gap-4 lg:flex-row lg:items-center">
        <div>
          <h2 className="font-heading text-xl font-bold">
            Alert Correlation &amp; Triage Center
          </h2>
          <p className="text-muted-foreground text-xs">
            Rule-based SIEM alert correlation, deduplication, confidence scoring, analyst
            triage, and incident escalation.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <select
            aria-label="Correlation evaluation dataset mode"
            value={evalMode}
            onChange={(e) => setEvalMode(e.target.value as DatasetMode)}
            className="border-input bg-background h-9 rounded-md border px-2.5 text-xs"
          >
            <option value="synthetic">Synthetic Events</option>
            <option value="imported">Imported Events</option>
            <option value="live">Live Telemetry</option>
          </select>
          {canWrite && (
            <Button
              size="sm"
              onClick={() => void handleRunCorrelation()}
              disabled={evaluating}
            >
              <Play className="size-3.5" />
              {evaluating ? "Correlating..." : "Run Correlation Engine"}
            </Button>
          )}
        </div>
      </div>

      {/* Mode Notice */}
      {(isDemoMode || !accessToken) && (
        <div className="flex items-center gap-2 rounded-lg border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-xs text-amber-500">
          <FlaskConical className="size-4 shrink-0" />
          <span>
            <strong>Demo Mode Active:</strong> Displaying synthetic correlation alerts
            &amp; rules using RFC 5737 documentation IPs. Sign in with Supabase to persist
            correlation rules and triage changes in PostgreSQL.
          </span>
        </div>
      )}

      {/* KPI Row */}
      <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
        <Card className="glass-panel">
          <CardHeader className="pb-2">
            <CardDescription className="text-xs">Total Alerts</CardDescription>
            <CardTitle className="font-heading text-2xl">{summary.total}</CardTitle>
          </CardHeader>
        </Card>
        <Card className="glass-panel">
          <CardHeader className="pb-2">
            <CardDescription className="text-xs">Critical / High Active</CardDescription>
            <CardTitle className="font-heading text-2xl text-[#EF4444]">
              {summary.criticalOrHigh}
            </CardTitle>
          </CardHeader>
        </Card>
        <Card className="glass-panel">
          <CardHeader className="pb-2">
            <CardDescription className="text-xs">Awaiting Triage</CardDescription>
            <CardTitle className="font-heading text-2xl text-[#00D9FF]">
              {summary.openNew}
            </CardTitle>
          </CardHeader>
        </Card>
        <Card className="glass-panel">
          <CardHeader className="pb-2">
            <CardDescription className="text-xs">False Positives</CardDescription>
            <CardTitle className="font-heading text-2xl text-slate-400">
              {summary.falsePos}
            </CardTitle>
          </CardHeader>
        </Card>
      </div>

      <Tabs defaultValue="alerts" className="space-y-4">
        <TabsList>
          <TabsTrigger value="alerts">
            <Activity className="mr-1.5 size-3.5" />
            Alerts Queue ({displayedAlerts.length})
          </TabsTrigger>
          <TabsTrigger value="rules">
            <SlidersHorizontal className="mr-1.5 size-3.5" />
            Correlation Rules ({rules.length})
          </TabsTrigger>
        </TabsList>

        <TabsContent value="alerts" className="space-y-4">
          <Card className="glass-panel">
            <CardHeader className="pb-3">
              <div className="flex flex-col gap-3 lg:flex-row lg:items-center lg:justify-between">
                <div className="relative flex-1">
                  <Search className="text-muted-foreground absolute top-2.5 left-2.5 size-4" />
                  <Input
                    value={query}
                    onChange={(e) => setQuery(e.target.value)}
                    placeholder="Search alerts by title, category, description, or sensor source..."
                    className="pl-8"
                  />
                </div>
                <div className="flex flex-wrap gap-2">
                  <select
                    aria-label="Filter by severity"
                    value={severityFilter}
                    onChange={(e) => setSeverityFilter(e.target.value)}
                    className="border-input bg-background h-9 rounded-md border px-2.5 text-xs"
                  >
                    <option value="all">All Severities</option>
                    <option value="critical">Critical</option>
                    <option value="high">High</option>
                    <option value="medium">Medium</option>
                    <option value="low">Low</option>
                    <option value="info">Info</option>
                  </select>
                  <select
                    aria-label="Filter by investigation status"
                    value={statusFilter}
                    onChange={(e) => setStatusFilter(e.target.value)}
                    className="border-input bg-background h-9 rounded-md border px-2.5 text-xs"
                  >
                    <option value="all">All Statuses</option>
                    <option value="new">New</option>
                    <option value="triaged">Triaged</option>
                    <option value="escalated">Escalated</option>
                    <option value="false_positive">False Positive</option>
                    <option value="resolved">Resolved</option>
                  </select>
                  <select
                    aria-label="Filter by dataset"
                    value={datasetFilter}
                    onChange={(e) =>
                      setDatasetFilter(e.target.value as "all" | "real" | "synthetic")
                    }
                    className="border-input bg-background h-9 rounded-md border px-2.5 text-xs"
                  >
                    <option value="all">All Datasets</option>
                    <option value="real">Live / Imported Only</option>
                    <option value="synthetic">Synthetic Demo Only</option>
                  </select>
                </div>
              </div>
            </CardHeader>

            <CardContent>
              <div className="overflow-x-auto">
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>Alert</TableHead>
                      <TableHead>Category &amp; Source</TableHead>
                      <TableHead>Severity</TableHead>
                      <TableHead>Confidence</TableHead>
                      <TableHead>Events</TableHead>
                      <TableHead>Status</TableHead>
                      <TableHead>Analyst</TableHead>
                      <TableHead className="text-right">Actions</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {loading && (
                      <TableRow>
                        <TableCell
                          colSpan={8}
                          className="text-muted-foreground py-8 text-center text-xs"
                        >
                          Loading organization alerts...
                        </TableCell>
                      </TableRow>
                    )}
                    {!loading && displayedAlerts.length === 0 && (
                      <TableRow>
                        <TableCell
                          colSpan={8}
                          className="text-muted-foreground py-8 text-center text-xs"
                        >
                          No alerts match the current filter. Try running the correlation
                          engine on synthetic or imported events.
                        </TableCell>
                      </TableRow>
                    )}
                    {displayedAlerts.map((alert) => (
                      <TableRow key={alert.id}>
                        <TableCell className="max-w-xs min-w-[230px] whitespace-normal">
                          <div className="space-y-1">
                            <div className="flex flex-wrap items-center gap-1.5">
                              <span className="text-primary font-mono text-[11px]">
                                {alert.id.slice(0, 8)}
                              </span>
                              {alert.is_synthetic && (
                                <Badge
                                  variant="warning"
                                  className="font-mono text-[10px]"
                                >
                                  SYNTHETIC
                                </Badge>
                              )}
                              {alert.rule_version > 0 && alert.rule_id && (
                                <Badge
                                  variant="outline"
                                  className="font-mono text-[10px]"
                                >
                                  Rule v{alert.rule_version}
                                </Badge>
                              )}
                            </div>
                            <p className="text-xs font-medium">{alert.title}</p>
                            <p className="text-muted-foreground font-mono text-[10px]">
                              {new Date(alert.detected_at).toLocaleString()}
                            </p>
                          </div>
                        </TableCell>
                        <TableCell className="text-xs">
                          <div className="font-medium">{alert.alert_category}</div>
                          <div className="text-muted-foreground font-mono text-[11px]">
                            {alert.source}
                          </div>
                        </TableCell>
                        <TableCell>
                          <SeverityBadge severity={toSeverityLevel(alert.severity)} />
                        </TableCell>
                        <TableCell className="font-mono text-xs">
                          <div className="flex items-center gap-2">
                            <div className="bg-muted h-1.5 w-14 overflow-hidden rounded-full">
                              <div
                                className="h-full bg-[#00D9FF]"
                                style={{
                                  width: `${Math.round((alert.confidence_score ?? 0.75) * 100)}%`,
                                }}
                              />
                            </div>
                            <span>
                              {Math.round((alert.confidence_score ?? 0.75) * 100)}%
                            </span>
                          </div>
                        </TableCell>
                        <TableCell className="font-mono text-xs">
                          <Badge variant="outline">
                            {alert.linked_event_ids.length || (alert.event_id ? 1 : 0)}
                          </Badge>
                        </TableCell>
                        <TableCell>
                          <div className="flex flex-col gap-1">
                            <Badge
                              variant={
                                alert.status === "resolved"
                                  ? "success"
                                  : alert.status === "escalated"
                                    ? "destructive"
                                    : alert.status === "false_positive"
                                      ? "outline"
                                      : "default"
                              }
                              className="w-fit font-mono text-[10px] uppercase"
                            >
                              {alert.status}
                            </Badge>
                            {alert.is_false_positive && (
                              <span className="text-muted-foreground text-[10px]">
                                False Positive
                              </span>
                            )}
                          </div>
                        </TableCell>
                        <TableCell className="text-xs">
                          {alert.assigned_to_name ?? (
                            <span className="text-muted-foreground">Unassigned</span>
                          )}
                        </TableCell>
                        <TableCell className="text-right">
                          <div className="flex flex-wrap justify-end gap-1.5">
                            <Button
                              size="xs"
                              variant="outline"
                              onClick={() => void openAlertInspection(alert)}
                            >
                              <Eye className="size-3" />
                              Inspect
                            </Button>
                            {canWrite && (
                              <>
                                <Button
                                  size="xs"
                                  variant="outline"
                                  onClick={() =>
                                    void handleQuickAlertUpdate(
                                      alert,
                                      {
                                        status: "triaged",
                                        assigned_to: user?.id ?? undefined,
                                      },
                                      `Alert ${alert.id.slice(0, 8)} triaged`
                                    )
                                  }
                                >
                                  <CheckCircle2 className="size-3 text-emerald-500" />
                                  Triage
                                </Button>
                                <Button
                                  size="xs"
                                  onClick={() => handleCreateIncidentFromAlert(alert)}
                                >
                                  <ShieldAlert className="size-3" />
                                  Create Incident from Alert
                                </Button>
                              </>
                            )}
                          </div>
                        </TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              </div>
            </CardContent>
          </Card>
        </TabsContent>

        <TabsContent value="rules" className="space-y-4">
          <Card className="glass-panel">
            <CardHeader className="flex flex-col justify-between gap-3 sm:flex-row sm:items-center">
              <div>
                <CardTitle className="text-base">
                  Configurable Correlation Rules
                </CardTitle>
                <CardDescription className="text-xs">
                  Threshold, sliding time window, cooldown suppression, versioning, and
                  automatic incident escalation rules.
                </CardDescription>
              </div>
              {canWrite && (
                <Button size="sm" onClick={openCreateRuleDialog}>
                  <Plus className="size-3.5" />
                  New Correlation Rule
                </Button>
              )}
            </CardHeader>
            <CardContent>
              <div className="overflow-x-auto">
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>Rule Name &amp; Type</TableHead>
                      <TableHead>Version</TableHead>
                      <TableHead>Threshold / Window</TableHead>
                      <TableHead>Cooldown</TableHead>
                      <TableHead>Severity</TableHead>
                      <TableHead>Auto-Incident</TableHead>
                      <TableHead>Status</TableHead>
                      <TableHead className="text-right">Actions</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {rules.map((rule) => (
                      <TableRow key={rule.id}>
                        <TableCell className="max-w-xs min-w-[230px] whitespace-normal">
                          <div className="space-y-0.5">
                            <div className="text-xs font-semibold">{rule.name}</div>
                            <div className="text-muted-foreground font-mono text-[11px]">
                              {RULE_TYPE_LABELS[rule.rule_type] ?? rule.rule_type}
                              {rule.mitre_technique ? ` · ${rule.mitre_technique}` : ""}
                            </div>
                          </div>
                        </TableCell>
                        <TableCell>
                          <Badge variant="purple" className="font-mono text-[10px]">
                            v{rule.version}
                          </Badge>
                        </TableCell>
                        <TableCell className="font-mono text-xs">
                          &ge; {rule.threshold} events / {rule.time_window_seconds}s
                        </TableCell>
                        <TableCell className="font-mono text-xs">
                          {rule.cooldown_seconds}s
                        </TableCell>
                        <TableCell>
                          <SeverityBadge severity={toSeverityLevel(rule.severity)} />
                        </TableCell>
                        <TableCell>
                          {rule.auto_create_incident ? (
                            <Badge variant="default" className="text-[10px]">
                              Yes ({rule.incident_severity ?? rule.severity})
                            </Badge>
                          ) : (
                            <span className="text-muted-foreground text-xs">Manual</span>
                          )}
                        </TableCell>
                        <TableCell>
                          <Badge
                            variant={rule.is_enabled ? "success" : "outline"}
                            className="font-mono text-[10px]"
                          >
                            {rule.is_enabled ? "ENABLED" : "DISABLED"}
                          </Badge>
                        </TableCell>
                        <TableCell className="text-right">
                          {canWrite && (
                            <div className="flex justify-end gap-1.5">
                              <Button
                                size="xs"
                                variant="outline"
                                onClick={() => openEditRuleDialog(rule)}
                              >
                                <Settings2 className="size-3" />
                                Configure
                              </Button>
                              <Button
                                size="xs"
                                variant="ghost"
                                onClick={() => void handleToggleRuleEnabled(rule)}
                              >
                                {rule.is_enabled ? "Disable" : "Enable"}
                              </Button>
                            </div>
                          )}
                        </TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              </div>
            </CardContent>
          </Card>
        </TabsContent>
      </Tabs>

      {/* Alert Detail Inspection Dialog */}
      <Dialog
        open={Boolean(selectedAlert)}
        onOpenChange={(open) => {
          if (!open) setSelectedAlert(null);
        }}
      >
        <DialogContent className="max-h-[88vh] max-w-3xl overflow-y-auto">
          {selectedAlert && (
            <>
              <DialogHeader>
                <div className="flex flex-wrap items-center gap-2">
                  <SeverityBadge severity={toSeverityLevel(selectedAlert.severity)} />
                  <Badge variant="outline" className="font-mono text-[10px]">
                    {selectedAlert.status.toUpperCase()}
                  </Badge>
                  {selectedAlert.is_synthetic && (
                    <Badge variant="warning" className="font-mono text-[10px]">
                      SYNTHETIC DEMO
                    </Badge>
                  )}
                  <Badge variant="purple" className="font-mono text-[10px]">
                    Confidence {Math.round(selectedAlert.confidence_score * 100)}%
                  </Badge>
                </div>
                <DialogTitle className="font-heading text-lg">
                  {selectedAlert.title}
                </DialogTitle>
                <DialogDescription className="text-xs">
                  Alert ID: <span className="font-mono">{selectedAlert.id}</span> ·
                  Category: {selectedAlert.alert_category} · Source:{" "}
                  {selectedAlert.source}
                  {selectedAlert.rule_name
                    ? ` · Rule: ${selectedAlert.rule_name} (v${selectedAlert.rule_version})`
                    : ""}
                </DialogDescription>
              </DialogHeader>

              <div className="space-y-4">
                {selectedAlert.description && (
                  <p className="bg-muted/40 rounded-md border p-3 text-xs">
                    {selectedAlert.description}
                  </p>
                )}

                {/* Linked Security Events */}
                <div className="space-y-2">
                  <h4 className="font-heading text-xs font-semibold uppercase">
                    Linked Security Events ({selectedAlert.linked_events.length})
                  </h4>
                  <div className="max-h-44 overflow-auto rounded-md border">
                    <Table>
                      <TableHeader>
                        <TableRow>
                          <TableHead>Time</TableHead>
                          <TableHead>Source / Host</TableHead>
                          <TableHead>Source IP</TableHead>
                          <TableHead>Severity</TableHead>
                          <TableHead>Description</TableHead>
                        </TableRow>
                      </TableHeader>
                      <TableBody>
                        {selectedAlert.linked_events.length === 0 ? (
                          <TableRow>
                            <TableCell
                              colSpan={5}
                              className="text-muted-foreground text-center text-xs"
                            >
                              No linked event telemetry records found.
                            </TableCell>
                          </TableRow>
                        ) : (
                          selectedAlert.linked_events.map((ev) => (
                            <TableRow key={ev.id}>
                              <TableCell className="font-mono text-[11px]">
                                {new Date(ev.timestamp).toLocaleTimeString()}
                              </TableCell>
                              <TableCell className="font-mono text-[11px]">
                                {ev.source} / {ev.hostname ?? "—"}
                              </TableCell>
                              <TableCell className="font-mono text-[11px]">
                                {ev.source_ip ?? "—"}
                              </TableCell>
                              <TableCell>
                                <SeverityBadge severity={toSeverityLevel(ev.severity)} />
                              </TableCell>
                              <TableCell className="text-xs">{ev.description}</TableCell>
                            </TableRow>
                          ))
                        )}
                      </TableBody>
                    </Table>
                  </div>
                </div>

                {/* Linked Incidents */}
                {selectedAlert.linked_incidents.length > 0 && (
                  <div className="space-y-1.5">
                    <h4 className="font-heading text-xs font-semibold uppercase">
                      Linked Incident Cases
                    </h4>
                    <div className="flex flex-wrap gap-2">
                      {selectedAlert.linked_incidents.map((inc) => (
                        <Button
                          key={inc.id}
                          size="xs"
                          variant="outline"
                          onClick={() => router.push(`/dashboard/incidents/${inc.id}`)}
                        >
                          <ShieldAlert className="size-3 text-[#00D9FF]" />
                          {inc.case_number} · {inc.status.toUpperCase()}
                        </Button>
                      ))}
                    </div>
                  </div>
                )}

                {/* Analyst Triage, Assignment & False Positive Form */}
                {canWrite && (
                  <div className="space-y-3 rounded-lg border p-3">
                    <div className="grid gap-3 sm:grid-cols-2">
                      <div className="space-y-1">
                        <label className="text-xs font-medium">Analyst Assignment</label>
                        <select
                          value={assigneeDraft}
                          onChange={(e) => setAssigneeDraft(e.target.value)}
                          className="border-input bg-background h-9 w-full rounded-md border px-2.5 text-xs"
                        >
                          <option value="">Unassigned</option>
                          {members.map((m) => (
                            <option key={m.user_id} value={m.user_id}>
                              {m.full_name || m.email} ({m.role})
                            </option>
                          ))}
                          {members.length === 0 && user && (
                            <option value={user.id}>{user.email} (Current User)</option>
                          )}
                        </select>
                      </div>
                      <div className="space-y-1">
                        <label className="text-xs font-medium">
                          False-Positive Reason (if applicable)
                        </label>
                        <Input
                          value={fpReasonDraft}
                          onChange={(e) => setFpReasonDraft(e.target.value)}
                          placeholder="e.g., Authorized vulnerability lab test..."
                          className="h-9 text-xs"
                        />
                      </div>
                    </div>

                    <div className="space-y-1">
                      <label className="text-xs font-medium">
                        Analyst Investigation Notes
                      </label>
                      <textarea
                        rows={3}
                        value={notesDraft}
                        onChange={(e) => setNotesDraft(e.target.value)}
                        placeholder="Record triage findings, source IP attribution, or IOC cross-checks..."
                        className="border-input bg-background w-full rounded-md border p-2 text-xs"
                      />
                    </div>

                    <div className="flex flex-wrap justify-between gap-2 pt-1">
                      <div className="flex flex-wrap gap-2">
                        <Button
                          size="xs"
                          variant="outline"
                          disabled={savingAlert}
                          onClick={() =>
                            void handleQuickAlertUpdate(
                              selectedAlert,
                              {
                                assigned_to: assigneeDraft || undefined,
                                unassign: assigneeDraft === "",
                                analyst_notes: notesDraft,
                              },
                              "Saved analyst triage notes"
                            )
                          }
                        >
                          <UserCheck className="size-3.5" />
                          Save Notes &amp; Assignment
                        </Button>
                        <Button
                          size="xs"
                          variant="ghost"
                          disabled={savingAlert}
                          onClick={() =>
                            void handleQuickAlertUpdate(
                              selectedAlert,
                              {
                                is_false_positive: !selectedAlert.is_false_positive,
                                false_positive_reason:
                                  fpReasonDraft || "Marked false positive by analyst",
                                analyst_notes: notesDraft,
                              },
                              selectedAlert.is_false_positive
                                ? "Cleared false-positive flag"
                                : "Alert marked as false positive"
                            )
                          }
                        >
                          <XCircle className="size-3.5" />
                          {selectedAlert.is_false_positive
                            ? "Unmark False Positive"
                            : "Mark False Positive"}
                        </Button>
                      </div>
                      <Button
                        size="xs"
                        onClick={() => handleCreateIncidentFromAlert(selectedAlert)}
                      >
                        <ShieldAlert className="size-3.5" />
                        Create Incident from Alert
                      </Button>
                      <Button
                        size="xs"
                        variant="outline"
                        onClick={() => void handleEscalateToIncident(selectedAlert)}
                      >
                        Quick Escalate
                      </Button>
                    </div>
                  </div>
                )}
              </div>
            </>
          )}
        </DialogContent>
      </Dialog>

      {/* Create / Configure Correlation Rule Dialog */}
      <Dialog
        open={createRuleOpen || Boolean(editingRule)}
        onOpenChange={(open) => {
          if (!open) {
            setCreateRuleOpen(false);
            setEditingRule(null);
          }
        }}
      >
        <DialogContent className="max-w-lg">
          <DialogHeader>
            <DialogTitle className="font-heading text-base">
              {editingRule
                ? `Configure Rule (${editingRule.name}) — Currently v${editingRule.version}`
                : "Create Correlation Rule"}
            </DialogTitle>
            <DialogDescription className="text-xs">
              {editingRule
                ? "Updating rule logic or thresholds automatically increments its version."
                : "Define threshold, sliding time window, cooldown suppression, and auto-escalation."}
            </DialogDescription>
          </DialogHeader>

          <div className="space-y-3">
            <div className="space-y-1">
              <label className="text-xs font-medium">Rule Name</label>
              <Input
                value={ruleFormName}
                onChange={(e) => setRuleFormName(e.target.value)}
                placeholder="e.g., High-Rate SSH Dictionary Burst"
              />
            </div>

            {!editingRule && (
              <div className="space-y-1">
                <label className="text-xs font-medium">Rule Strategy</label>
                <select
                  value={ruleFormType}
                  onChange={(e) => setRuleFormType(e.target.value as CorrelationRuleType)}
                  className="border-input bg-background h-9 w-full rounded-md border px-2.5 text-xs"
                >
                  <option value="failed_auth">
                    Multiple Failed Authentication Events
                  </option>
                  <option value="repeated_source">
                    Repeated Security Events From Same Source
                  </option>
                  <option value="file_integrity">
                    Unexpected File Integrity Changes
                  </option>
                  <option value="high_severity_sensor">
                    Repeated High-Severity Sensor Alerts
                  </option>
                  <option value="endpoint_suspicious">
                    Suspicious Activity Across Registered Endpoints
                  </option>
                </select>
              </div>
            )}

            <div className="grid grid-cols-3 gap-2">
              <div className="space-y-1">
                <label className="text-xs font-medium">Threshold</label>
                <Input
                  type="number"
                  min={1}
                  max={500}
                  value={ruleFormThreshold}
                  onChange={(e) =>
                    setRuleFormThreshold(Math.max(1, Number(e.target.value) || 1))
                  }
                />
              </div>
              <div className="space-y-1">
                <label className="text-xs font-medium">Window (s)</label>
                <Input
                  type="number"
                  min={10}
                  max={86400}
                  value={ruleFormWindow}
                  onChange={(e) =>
                    setRuleFormWindow(Math.max(10, Number(e.target.value) || 10))
                  }
                />
              </div>
              <div className="space-y-1">
                <label className="text-xs font-medium">Cooldown (s)</label>
                <Input
                  type="number"
                  min={0}
                  max={86400}
                  value={ruleFormCooldown}
                  onChange={(e) =>
                    setRuleFormCooldown(Math.max(0, Number(e.target.value) || 0))
                  }
                />
              </div>
            </div>

            <div className="grid grid-cols-2 gap-3">
              <div className="space-y-1">
                <label className="text-xs font-medium">Alert Severity</label>
                <select
                  value={ruleFormSeverity}
                  onChange={(e) =>
                    setRuleFormSeverity(
                      e.target.value as "info" | "low" | "medium" | "high" | "critical"
                    )
                  }
                  className="border-input bg-background h-9 w-full rounded-md border px-2.5 text-xs"
                >
                  <option value="critical">Critical</option>
                  <option value="high">High</option>
                  <option value="medium">Medium</option>
                  <option value="low">Low</option>
                  <option value="info">Info</option>
                </select>
              </div>
              <div className="flex items-end pb-2">
                <label className="flex cursor-pointer items-center gap-2 text-xs">
                  <input
                    type="checkbox"
                    checked={ruleFormAutoIncident}
                    onChange={(e) => setRuleFormAutoIncident(e.target.checked)}
                    className="size-4 rounded"
                  />
                  Auto-create Incident on trigger
                </label>
              </div>
            </div>

            <div className="space-y-1">
              <label className="text-xs font-medium">Description</label>
              <Input
                value={ruleFormDesc}
                onChange={(e) => setRuleFormDesc(e.target.value)}
                placeholder="Rule logic summary..."
              />
            </div>

            <div className="flex justify-end gap-2 pt-2">
              <Button
                variant="outline"
                size="sm"
                onClick={() => {
                  setCreateRuleOpen(false);
                  setEditingRule(null);
                }}
              >
                Cancel
              </Button>
              <Button
                size="sm"
                disabled={savingRule}
                onClick={() => void handleSaveRule()}
              >
                {savingRule
                  ? "Saving..."
                  : editingRule
                    ? `Save as v${editingRule.version + 1}`
                    : "Create Rule"}
              </Button>
            </div>
          </div>
        </DialogContent>
      </Dialog>
    </div>
  );
}
