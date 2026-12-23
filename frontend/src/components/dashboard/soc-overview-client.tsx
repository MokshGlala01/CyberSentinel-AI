"use client";

import Link from "next/link";
import { useCallback, useEffect, useState } from "react";
import {
  Activity,
  AlertOctagon,
  ArrowUpRight,
  CheckCircle2,
  Database,
  Eye,
  FlaskConical,
  HardDrive,
  Radio,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";
import { motion } from "motion/react";
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Legend,
  Line,
  LineChart,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { toast } from "sonner";

import { AnimatedCounter } from "@/components/animated-counter";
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
import { Skeleton } from "@/components/ui/skeleton";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { Tabs, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { MITRE_TECHNIQUES, type SeverityLevel } from "@/data/demo-soc-data";
import {
  buildDemoDashboardFallback,
  SYNTHETIC_DEMO_EVENTS,
} from "@/data/synthetic-demo-dataset";
import { useRealtimeSoc } from "@/hooks/use-realtime-soc";
import {
  fetchDashboardMetricsApi,
  fetchEventDetailApi,
  seedFullDemoDatasetApi,
  type DashboardMetricsPayload,
  type DatasetMode,
  type NormalizedSecurityEvent,
  type SecurityEventDetail,
} from "@/lib/api";

const SEVERITY_COLOR_MAP: Record<string, string> = {
  Critical: "#EF4444",
  High: "#F59E0B",
  Medium: "#6366F1",
  Low: "#00D9FF",
  Info: "#22C55E",
};

function toSeverityLevel(sev: string): SeverityLevel {
  const lower = sev.toLowerCase();
  if (
    lower === "critical" ||
    lower === "high" ||
    lower === "medium" ||
    lower === "low" ||
    lower === "info"
  ) {
    return lower;
  }
  return "info";
}

export function SocOverviewClient() {
  const { accessToken, activeOrgId, activeRole, isDemoMode } = useAuth();
  const realtime = useRealtimeSoc();
  const [datasetMode, setDatasetMode] = useState<DatasetMode>("live");
  const [metrics, setMetrics] = useState<DashboardMetricsPayload>(() =>
    buildDemoDashboardFallback()
  );
  const [isApiBacked, setIsApiBacked] = useState(false);
  const [isLoading, setIsLoading] = useState(false);
  const [seedingDemo, setSeedingDemo] = useState(false);
  const [searchTerm, setSearchTerm] = useState("");
  const [selectedEvent, setSelectedEvent] = useState<SecurityEventDetail | null>(null);

  const loadDashboard = useCallback(
    async (mode: DatasetMode, showToast = false) => {
      if (isDemoMode || !accessToken || !activeOrgId) {
        setMetrics(buildDemoDashboardFallback());
        setIsApiBacked(false);
        if (showToast) {
          toast.info("Refreshed 220-event isolated synthetic demo dataset");
        }
        return;
      }

      setIsLoading(true);
      const res = await fetchDashboardMetricsApi(accessToken, mode, activeOrgId);
      setIsLoading(false);

      if (res.ok && res.data) {
        setMetrics(res.data);
        setIsApiBacked(true);
        if (showToast) {
          toast.success(`Loaded ${mode} metrics from FastAPI`);
        }
      } else {
        setMetrics(buildDemoDashboardFallback());
        setIsApiBacked(false);
        if (showToast) {
          toast.warning("Backend unavailable; displaying offline synthetic fallback", {
            description: res.error,
          });
        }
      }
    },
    [accessToken, activeOrgId, isDemoMode]
  );

  useEffect(() => {
    const id = requestAnimationFrame(() => {
      void loadDashboard(datasetMode, false);
    });
    return () => cancelAnimationFrame(id);
  }, [datasetMode, loadDashboard, realtime.lastEventAt]);

  const handleInspectEvent = async (evt: NormalizedSecurityEvent) => {
    if (isApiBacked && accessToken && activeOrgId) {
      const res = await fetchEventDetailApi(accessToken, evt.id, activeOrgId);
      if (res.ok && res.data) {
        setSelectedEvent(res.data);
        return;
      }
    }
    const localMatch = SYNTHETIC_DEMO_EVENTS.find((item) => item.id === evt.id);
    setSelectedEvent(
      localMatch ?? {
        ...evt,
        mitre_tactic: null,
        mitre_technique: null,
        dedup_hash: null,
        ingested_at: evt.timestamp,
        raw_payload: {
          id: evt.id,
          source: evt.source,
          hostname: evt.hostname,
          source_ip: evt.source_ip,
          destination_ip: evt.destination_ip,
          rule_id: evt.rule_id,
          description: evt.description,
        },
      }
    );
  };

  const handleLoadFullDemoDataset = async () => {
    if (!accessToken || !activeOrgId) return;
    setSeedingDemo(true);
    const res = await seedFullDemoDatasetApi(accessToken, activeOrgId);
    setSeedingDemo(false);
    if (!res.ok || !res.data) {
      toast.error("Failed to load demo dataset", { description: res.error });
      return;
    }
    toast.success("Loaded isolated synthetic demo dataset", {
      description: "Switching SOC Overview to Synthetic dataset mode.",
    });
    setDatasetMode("synthetic");
    await loadDashboard("synthetic", false);
  };

  const filteredEvents = metrics.recent_security_activity.filter((evt) => {
    const q = searchTerm.trim().toLowerCase();
    if (!q) return true;
    return (
      evt.id.toLowerCase().includes(q) ||
      (evt.hostname ?? "").toLowerCase().includes(q) ||
      (evt.source_ip ?? "").toLowerCase().includes(q) ||
      evt.description.toLowerCase().includes(q) ||
      (evt.rule_id ?? "").toLowerCase().includes(q)
    );
  });

  const kpiCards = [
    {
      label: "Total Security Events",
      value: metrics.total_events,
      sub: isApiBacked ? `${metrics.dataset_mode} dataset` : "220 synthetic fallback",
      icon: Activity,
      accent: "text-[#00D9FF]",
    },
    {
      label: "Critical Alerts",
      value: metrics.critical_alerts,
      sub: "Open high-priority alerts",
      icon: AlertOctagon,
      accent: "text-[#EF4444]",
    },
    {
      label: "Active Incidents",
      value: metrics.active_incidents,
      sub: "Open / investigating cases",
      icon: ShieldAlert,
      accent: "text-[#F59E0B]",
    },
    {
      label: "Monitored Endpoints",
      value: metrics.monitored_endpoints,
      sub: "Active organization assets",
      icon: HardDrive,
      accent: "text-[#6366F1]",
    },
    {
      label: "Resolved Incidents",
      value: metrics.resolved_incidents,
      sub: "Closed cases",
      icon: CheckCircle2,
      accent: "text-[#22C55E]",
    },
    {
      label: "Security Posture Score",
      value: metrics.security_posture_score,
      suffix: "/100",
      sub: isApiBacked ? "Database-derived score" : "Synthetic baseline",
      icon: ShieldCheck,
      accent: "text-[#00D9FF]",
    },
  ];

  const sourceBreakdownData = Object.entries(metrics.source_distribution).map(
    ([source, count]) => ({ source, count })
  );

  return (
    <div className="flex flex-col gap-6">
      {/* Top Action & Dataset Mode Selector */}
      <div className="flex flex-col justify-between gap-3 lg:flex-row lg:items-center">
        <div>
          <h2 className="font-heading text-xl font-bold tracking-tight sm:text-2xl">
            Security Operations Center Overview
          </h2>
          <p className="text-muted-foreground text-xs sm:text-sm">
            {isApiBacked
              ? "API-driven statistics calculated directly from your organization database."
              : "Offline synthetic demonstration statistics (RFC 5737 documentation IPs)."}
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {!isDemoMode && accessToken && (
            <Tabs
              value={datasetMode}
              onValueChange={(v) => setDatasetMode(v as DatasetMode)}
            >
              <TabsList>
                <TabsTrigger value="live">Live</TabsTrigger>
                <TabsTrigger value="imported">Imported</TabsTrigger>
                <TabsTrigger value="synthetic">Synthetic</TabsTrigger>
              </TabsList>
            </Tabs>
          )}
          <Button
            type="button"
            variant="outline"
            size="sm"
            onClick={() => void loadDashboard(datasetMode, true)}
            disabled={isLoading}
          >
            <RefreshCw className={`size-4 ${isLoading ? "animate-spin" : ""}`} />
            Refresh
          </Button>
          <Button size="sm" asChild>
            <Link href="/dashboard/events">
              SIEM Explorer
              <ArrowUpRight className="size-4" />
            </Link>
          </Button>
        </div>
      </div>

      {/* Non-crashing Supabase Realtime Warning */}
      {realtime.status === "error" && (
        <div
          role="status"
          className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-amber-500/35 bg-amber-500/10 px-4 py-2 text-xs text-amber-400"
        >
          <span>
            <strong>Realtime Stream Standby:</strong>{" "}
            {realtime.errorMessage ??
              "Live push updates are temporarily unavailable; REST API metrics remain active."}
          </span>
          <Button size="xs" variant="outline" onClick={() => realtime.reconnect()}>
            Reconnect Stream
          </Button>
        </div>
      )}

      {/* Monitoring Honesty Indicator */}
      <div
        role="status"
        className={`flex flex-col gap-2 rounded-xl border px-4 py-2.5 text-xs sm:flex-row sm:items-center sm:justify-between ${
          metrics.is_realtime_monitoring && isApiBacked
            ? "border-emerald-500/30 bg-emerald-500/10"
            : "border-cyan-500/30 bg-cyan-500/10"
        }`}
      >
        <div className="flex items-center gap-2">
          {metrics.is_realtime_monitoring && isApiBacked ? (
            <Radio className="size-4 shrink-0 text-emerald-500" />
          ) : (
            <FlaskConical className="size-4 shrink-0 text-[#00D9FF]" />
          )}
          <span>{metrics.monitoring_notice}</span>
        </div>
        <Badge
          variant={
            metrics.is_realtime_monitoring && isApiBacked ? "success" : "secondary"
          }
          className="w-fit font-mono text-[10px] uppercase"
        >
          {metrics.is_realtime_monitoring && isApiBacked
            ? "Live Monitoring"
            : metrics.dataset_mode === "synthetic"
              ? "Synthetic Demo · RFC 5737"
              : "Non-Real-Time Dataset"}
        </Badge>
      </div>

      {/* Empty Live Workspace Guidance */}
      {isApiBacked &&
        datasetMode === "live" &&
        metrics.total_events === 0 &&
        metrics.active_incidents === 0 && (
          <div className="flex flex-col gap-3 rounded-xl border border-amber-500/30 bg-amber-500/10 px-4 py-3 text-xs sm:flex-row sm:items-center sm:justify-between">
            <div className="flex items-start gap-2.5 sm:items-center">
              <Database className="mt-0.5 size-4 shrink-0 text-amber-500 sm:mt-0" />
              <span>
                <strong>Live Workspace Empty:</strong> No live sensor telemetry has been
                ingested for this organization yet. Load the isolated synthetic dataset to
                explore charts, incidents, forensics, and reports without mixing live
                data.
              </span>
            </div>
            <div className="flex flex-wrap gap-2">
              {activeRole === "administrator" && (
                <Button
                  size="xs"
                  disabled={seedingDemo}
                  onClick={() => void handleLoadFullDemoDataset()}
                  className="bg-[#00D9FF] font-semibold text-[#070B14] hover:bg-[#00D9FF]/90"
                >
                  {seedingDemo ? "Loading..." : "Load Demo Dataset"}
                </Button>
              )}
              <Button
                size="xs"
                variant="outline"
                onClick={() => setDatasetMode("synthetic")}
              >
                View Synthetic
              </Button>
            </div>
          </div>
        )}

      {/* 6 KPI Cards */}
      <section
        aria-label="Key Security Metrics"
        className="grid gap-4 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-6"
      >
        {kpiCards.map((card, index) => {
          const Icon = card.icon;
          return (
            <motion.div
              key={card.label}
              initial={{ opacity: 0, y: 10 }}
              animate={{ opacity: 1, y: 0 }}
              transition={{ duration: 0.3, delay: index * 0.04 }}
            >
              <Card className="glass-panel h-full gap-2 py-4">
                <CardHeader className="flex flex-row items-center justify-between px-4 pb-1">
                  <CardTitle className="text-muted-foreground text-xs font-medium">
                    {card.label}
                  </CardTitle>
                  <Icon className={`size-4 ${card.accent}`} />
                </CardHeader>
                <CardContent className="px-4">
                  {isLoading ? (
                    <Skeleton className="h-8 w-24" />
                  ) : (
                    <div className="font-heading text-2xl font-bold">
                      <AnimatedCounter value={card.value} suffix={card.suffix ?? ""} />
                    </div>
                  )}
                  <p className="text-muted-foreground mt-1 text-[11px]">{card.sub}</p>
                </CardContent>
              </Card>
            </motion.div>
          );
        })}
      </section>

      {/* Row 1 Charts: Event Trends Line Chart + Severity Distribution Donut Chart */}
      <section className="grid min-w-0 gap-6 lg:grid-cols-12">
        <Card className="glass-panel min-w-0 lg:col-span-8">
          <CardHeader className="flex flex-row items-center justify-between">
            <div>
              <CardTitle>Security Event Trends</CardTitle>
              <CardDescription>
                Hourly event volume &amp; critical/high detections ({metrics.dataset_mode}
                )
              </CardDescription>
            </div>
            <Badge variant="outline" className="font-mono text-[10px] uppercase">
              <Database className="mr-1 size-3" />
              {isApiBacked ? "API Derived" : "Synthetic"}
            </Badge>
          </CardHeader>
          <CardContent className="h-72">
            {isLoading ? (
              <Skeleton className="h-full w-full" />
            ) : metrics.event_trends.length === 0 ? (
              <div className="text-muted-foreground flex h-full items-center justify-center text-xs">
                No events recorded in the `{metrics.dataset_mode}` dataset yet. Import
                logs or seed synthetic events in SIEM Explorer.
              </div>
            ) : (
              <ResponsiveContainer width="100%" height="100%">
                <LineChart data={metrics.event_trends}>
                  <CartesianGrid strokeDasharray="3 3" stroke="var(--border)" />
                  <XAxis
                    dataKey="bucket"
                    stroke="var(--muted-foreground)"
                    fontSize={11}
                  />
                  <YAxis stroke="var(--muted-foreground)" fontSize={11} />
                  <Tooltip
                    contentStyle={{
                      backgroundColor: "var(--card)",
                      borderColor: "var(--border)",
                      borderRadius: "8px",
                      fontSize: "12px",
                    }}
                  />
                  <Legend wrapperStyle={{ fontSize: "12px" }} />
                  <Line
                    type="monotone"
                    dataKey="total"
                    name="Total Events"
                    stroke="#00D9FF"
                    strokeWidth={2}
                    dot={false}
                  />
                  <Line
                    type="monotone"
                    dataKey="critical_or_high"
                    name="Critical / High"
                    stroke="#EF4444"
                    strokeWidth={2}
                    dot={{ r: 3 }}
                  />
                </LineChart>
              </ResponsiveContainer>
            )}
          </CardContent>
        </Card>

        <Card className="glass-panel min-w-0 lg:col-span-4">
          <CardHeader>
            <CardTitle>Severity Distribution</CardTitle>
            <CardDescription>
              Calculated across {metrics.total_events.toLocaleString()}{" "}
              {metrics.dataset_mode} events
            </CardDescription>
          </CardHeader>
          <CardContent className="h-72">
            {isLoading ? (
              <Skeleton className="h-full w-full" />
            ) : (
              <ResponsiveContainer width="100%" height="100%">
                <PieChart>
                  <Pie
                    data={metrics.severity_distribution}
                    dataKey="value"
                    nameKey="name"
                    innerRadius={56}
                    outerRadius={86}
                    paddingAngle={3}
                  >
                    {metrics.severity_distribution.map((entry) => (
                      <Cell
                        key={entry.name}
                        fill={SEVERITY_COLOR_MAP[entry.name] ?? "#00D9FF"}
                      />
                    ))}
                  </Pie>
                  <Tooltip
                    contentStyle={{
                      backgroundColor: "var(--card)",
                      borderColor: "var(--border)",
                      borderRadius: "8px",
                      fontSize: "12px",
                    }}
                  />
                  <Legend wrapperStyle={{ fontSize: "12px" }} />
                </PieChart>
              </ResponsiveContainer>
            )}
          </CardContent>
        </Card>
      </section>

      {/* Row 2 Charts: Events by Source + Trend Area Chart */}
      <section className="grid min-w-0 gap-6 lg:grid-cols-12">
        <Card className="glass-panel min-w-0 lg:col-span-5">
          <CardHeader>
            <CardTitle>Events by Log Source</CardTitle>
            <CardDescription>
              Distribution across Wazuh, Snort, Windows, Linux &amp; ML adapters
            </CardDescription>
          </CardHeader>
          <CardContent className="h-64">
            {sourceBreakdownData.length === 0 ? (
              <div className="text-muted-foreground flex h-full items-center justify-center text-xs">
                No source telemetry in this dataset mode.
              </div>
            ) : (
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={sourceBreakdownData}>
                  <CartesianGrid strokeDasharray="3 3" stroke="var(--border)" />
                  <XAxis
                    dataKey="source"
                    stroke="var(--muted-foreground)"
                    fontSize={11}
                  />
                  <YAxis stroke="var(--muted-foreground)" fontSize={11} />
                  <Tooltip
                    contentStyle={{
                      backgroundColor: "var(--card)",
                      borderColor: "var(--border)",
                      borderRadius: "8px",
                      fontSize: "12px",
                    }}
                  />
                  <Bar
                    dataKey="count"
                    name="Events"
                    fill="#6366F1"
                    radius={[6, 6, 0, 0]}
                  />
                </BarChart>
              </ResponsiveContainer>
            )}
          </CardContent>
        </Card>

        <Card className="glass-panel min-w-0 lg:col-span-7">
          <CardHeader>
            <CardTitle>Telemetry Ingestion Intensity</CardTitle>
            <CardDescription>
              Time-bucketed volume for `{metrics.dataset_mode}` events
            </CardDescription>
          </CardHeader>
          <CardContent className="h-64">
            {metrics.event_trends.length === 0 ? (
              <div className="text-muted-foreground flex h-full items-center justify-center text-xs">
                No trend data available yet.
              </div>
            ) : (
              <ResponsiveContainer width="100%" height="100%">
                <AreaChart data={metrics.event_trends}>
                  <CartesianGrid strokeDasharray="3 3" stroke="var(--border)" />
                  <XAxis
                    dataKey="bucket"
                    stroke="var(--muted-foreground)"
                    fontSize={11}
                  />
                  <YAxis stroke="var(--muted-foreground)" fontSize={11} />
                  <Tooltip
                    contentStyle={{
                      backgroundColor: "var(--card)",
                      borderColor: "var(--border)",
                      borderRadius: "8px",
                      fontSize: "12px",
                    }}
                  />
                  <Legend wrapperStyle={{ fontSize: "12px" }} />
                  <Area
                    type="monotone"
                    dataKey="total"
                    name="Total Events"
                    stroke="#00D9FF"
                    fill="#00D9FF"
                    fillOpacity={0.18}
                  />
                  <Area
                    type="monotone"
                    dataKey="critical_or_high"
                    name="High/Critical"
                    stroke="#EF4444"
                    fill="#EF4444"
                    fillOpacity={0.15}
                  />
                </AreaChart>
              </ResponsiveContainer>
            )}
          </CardContent>
        </Card>
      </section>

      {/* Recent Security Activity Table */}
      <Card className="glass-panel min-w-0">
        <CardHeader className="flex flex-col justify-between gap-3 sm:flex-row sm:items-center">
          <div>
            <CardTitle>Recent Security Activity</CardTitle>
            <CardDescription>
              Latest normalized events in `{metrics.dataset_mode}` mode
            </CardDescription>
          </div>
          <div className="w-full sm:w-64">
            <Input
              placeholder="Filter host, IP, rule, or text..."
              value={searchTerm}
              onChange={(e) => setSearchTerm(e.target.value)}
            />
          </div>
        </CardHeader>
        <CardContent>
          <div className="overflow-x-auto">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Time (UTC)</TableHead>
                  <TableHead>Source</TableHead>
                  <TableHead>Host</TableHead>
                  <TableHead>Src -&gt; Dst IP</TableHead>
                  <TableHead>Description</TableHead>
                  <TableHead>Rule</TableHead>
                  <TableHead>Severity</TableHead>
                  <TableHead className="text-right">Action</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {filteredEvents.length === 0 ? (
                  <TableRow>
                    <TableCell
                      colSpan={8}
                      className="text-muted-foreground py-6 text-center text-xs"
                    >
                      No matching security events in `{metrics.dataset_mode}` mode.
                    </TableCell>
                  </TableRow>
                ) : (
                  filteredEvents.map((evt) => (
                    <TableRow key={evt.id}>
                      <TableCell className="text-muted-foreground font-mono text-xs">
                        {new Date(evt.timestamp).toISOString().slice(11, 19)}
                      </TableCell>
                      <TableCell>
                        <Badge variant="secondary" className="text-[11px]">
                          {evt.source}
                        </Badge>
                      </TableCell>
                      <TableCell className="font-mono text-xs">
                        {evt.hostname ?? "—"}
                      </TableCell>
                      <TableCell className="text-muted-foreground font-mono text-xs">
                        {evt.source_ip ?? "—"} -&gt; {evt.destination_ip ?? "—"}
                      </TableCell>
                      <TableCell className="max-w-xs truncate text-xs">
                        {evt.description}
                      </TableCell>
                      <TableCell className="font-mono text-xs text-[#6366F1]">
                        {evt.rule_id ?? "—"}
                      </TableCell>
                      <TableCell>
                        <SeverityBadge severity={toSeverityLevel(evt.severity)} />
                      </TableCell>
                      <TableCell className="text-right">
                        <Button
                          type="button"
                          variant="ghost"
                          size="xs"
                          onClick={() => void handleInspectEvent(evt)}
                        >
                          <Eye className="size-3.5" />
                          Inspect
                        </Button>
                      </TableCell>
                    </TableRow>
                  ))
                )}
              </TableBody>
            </Table>
          </div>
        </CardContent>
      </Card>

      {/* Active Endpoints + MITRE ATT&CK Overview */}
      <section className="grid min-w-0 gap-6 lg:grid-cols-12">
        <Card className="glass-panel min-w-0 lg:col-span-6">
          <CardHeader className="flex flex-row items-center justify-between">
            <div>
              <CardTitle>Active Endpoints</CardTitle>
              <CardDescription>Organization assets &amp; status</CardDescription>
            </div>
            <Button variant="ghost" size="xs" asChild>
              <Link href="/dashboard/endpoints">Manage All</Link>
            </Button>
          </CardHeader>
          <CardContent className="grid gap-3 sm:grid-cols-2">
            {metrics.active_endpoints.length === 0 ? (
              <p className="text-muted-foreground text-xs">
                No endpoints registered in this organization yet.
              </p>
            ) : (
              metrics.active_endpoints.map((ep) => (
                <div
                  key={ep.id}
                  className="border-border bg-background/70 rounded-lg border p-3.5"
                >
                  <div className="flex items-center justify-between gap-2">
                    <p className="font-mono text-xs font-semibold">{ep.hostname}</p>
                    <Badge
                      variant={
                        ep.status === "active"
                          ? "success"
                          : ep.status === "isolated"
                            ? "destructive"
                            : "warning"
                      }
                      className="text-[10px] uppercase"
                    >
                      {ep.status}
                    </Badge>
                  </div>
                  <p className="text-muted-foreground mt-1 font-mono text-[11px]">
                    {ep.ip_address} · {ep.os_family ?? ep.asset_type}
                  </p>
                  <div className="text-muted-foreground mt-2 flex items-center justify-between text-[11px]">
                    <span>Type: {ep.asset_type}</span>
                    <span>Criticality: {ep.criticality}</span>
                  </div>
                </div>
              ))
            )}
          </CardContent>
        </Card>

        <Card className="glass-panel min-w-0 lg:col-span-6">
          <CardHeader className="flex flex-row items-center justify-between">
            <div>
              <CardTitle>MITRE ATT&amp;CK Technique Overview</CardTitle>
              <CardDescription>Detection mapping coverage reference</CardDescription>
            </div>
            <Button variant="ghost" size="xs" asChild>
              <Link href="/dashboard/intelligence">Intel Matrix</Link>
            </Button>
          </CardHeader>
          <CardContent className="space-y-3">
            {MITRE_TECHNIQUES.map((item) => (
              <div
                key={item.id}
                className="border-border bg-background/70 space-y-1.5 rounded-lg border p-3"
              >
                <div className="flex items-center justify-between gap-2 text-xs">
                  <div className="flex items-center gap-2">
                    <span className="text-primary font-mono font-semibold">
                      {item.id}
                    </span>
                    <span className="font-medium">{item.technique}</span>
                  </div>
                  <SeverityBadge severity={item.severity} />
                </div>
                <div className="flex items-center gap-2">
                  <div className="bg-secondary h-1.5 flex-1 overflow-hidden rounded-full">
                    <div
                      className="h-full rounded-full bg-gradient-to-r from-[#00D9FF] to-[#6366F1]"
                      style={{ width: `${item.coverage}%` }}
                    />
                  </div>
                  <span className="text-muted-foreground font-mono text-[10px]">
                    {item.coverage}% cov
                  </span>
                </div>
              </div>
            ))}
          </CardContent>
        </Card>
      </section>

      {/* Event Details Modal */}
      <Dialog
        open={Boolean(selectedEvent)}
        onOpenChange={(open) => {
          if (!open) setSelectedEvent(null);
        }}
      >
        <DialogContent className="max-w-2xl">
          <DialogHeader>
            <DialogTitle className="flex items-center gap-2">
              <span className="text-primary font-mono text-xs">{selectedEvent?.id}</span>
              <span>Normalized Event Details</span>
            </DialogTitle>
            <DialogDescription>
              {selectedEvent?.source} · {selectedEvent?.hostname ?? "unknown host"} ·{" "}
              {selectedEvent?.protocol ?? "N/A"} · {selectedEvent?.rule_id ?? "no-rule"}
            </DialogDescription>
          </DialogHeader>
          {selectedEvent && (
            <div className="space-y-3">
              <pre className="border-border bg-background text-primary max-h-64 overflow-auto rounded-lg border p-4 font-mono text-xs">
                {JSON.stringify(selectedEvent.raw_payload, null, 2)}
              </pre>
              <div className="flex justify-end">
                <Button size="sm" onClick={() => setSelectedEvent(null)}>
                  Close
                </Button>
              </div>
            </div>
          )}
        </DialogContent>
      </Dialog>
    </div>
  );
}
