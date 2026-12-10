"use client";

import Link from "next/link";
import { useState } from "react";
import {
  Activity,
  AlertOctagon,
  ArrowUpRight,
  CheckCircle2,
  Eye,
  HardDrive,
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
import {
  DEMO_KPIS,
  INCIDENT_STATUS_DATA,
  MITRE_TECHNIQUES,
  MONITORED_ENDPOINTS,
  NETWORK_TRAFFIC_DATA,
  RECENT_SECURITY_EVENTS,
  SEVERITY_DISTRIBUTION,
  THREAT_ACTIVITY_24H,
  type SecurityEventRow,
} from "@/data/demo-soc-data";

export function SocOverviewClient() {
  const [isRefreshing, setIsRefreshing] = useState(false);
  const [searchTerm, setSearchTerm] = useState("");
  const [selectedEvent, setSelectedEvent] = useState<SecurityEventRow | null>(null);

  const triggerDemoRefresh = () => {
    setIsRefreshing(true);
    setTimeout(() => {
      setIsRefreshing(false);
      toast.success("Demo telemetry refreshed", {
        description: "Synthetic SOC widgets synchronized (Phase 2 Demo Mode).",
      });
    }, 550);
  };

  const filteredEvents = RECENT_SECURITY_EVENTS.filter(
    (evt) =>
      evt.id.toLowerCase().includes(searchTerm.toLowerCase()) ||
      evt.host.toLowerCase().includes(searchTerm.toLowerCase()) ||
      evt.eventType.toLowerCase().includes(searchTerm.toLowerCase()) ||
      evt.mitreId.toLowerCase().includes(searchTerm.toLowerCase())
  );

  const kpiCards = [
    {
      label: "Total Security Events",
      value: DEMO_KPIS.totalSecurityEvents,
      sub: "24h synthetic ingestion",
      icon: Activity,
      accent: "text-[#00D9FF]",
    },
    {
      label: "Critical Alerts",
      value: DEMO_KPIS.criticalAlerts,
      sub: "Requires immediate triage",
      icon: AlertOctagon,
      accent: "text-[#EF4444]",
    },
    {
      label: "Active Incidents",
      value: DEMO_KPIS.activeIncidents,
      sub: "2 open · 3 investigating",
      icon: ShieldAlert,
      accent: "text-[#F59E0B]",
    },
    {
      label: "Monitored Endpoints",
      value: DEMO_KPIS.monitoredEndpoints,
      sub: "Wazuh & Snort mesh",
      icon: HardDrive,
      accent: "text-[#6366F1]",
    },
    {
      label: "Resolved Incidents",
      value: DEMO_KPIS.resolvedIncidents,
      sub: "96.2% SLA compliance",
      icon: CheckCircle2,
      accent: "text-[#22C55E]",
    },
    {
      label: "Security Posture Score",
      value: DEMO_KPIS.securityPostureScore,
      suffix: "/100",
      sub: "Demo risk index",
      icon: ShieldCheck,
      accent: "text-[#00D9FF]",
    },
  ];

  return (
    <div className="flex flex-col gap-6">
      {/* Top Action Row */}
      <div className="flex flex-col justify-between gap-3 sm:flex-row sm:items-center">
        <div>
          <h2 className="font-heading text-xl font-bold tracking-tight sm:text-2xl">
            Security Operations Center Overview
          </h2>
          <p className="text-muted-foreground text-xs sm:text-sm">
            Unified telemetry snapshot across SIEM, NIDS, ML Anomaly Engine, and SOAR
            (Synthetic Demo Data).
          </p>
        </div>
        <div className="flex items-center gap-2">
          <Button
            type="button"
            variant="outline"
            size="sm"
            onClick={triggerDemoRefresh}
            disabled={isRefreshing}
          >
            <RefreshCw className={`size-4 ${isRefreshing ? "animate-spin" : ""}`} />
            Refresh Demo Feed
          </Button>
          <Button size="sm" asChild>
            <Link href="/dashboard/incidents">
              View Incidents
              <ArrowUpRight className="size-4" />
            </Link>
          </Button>
        </div>
      </div>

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
                  {isRefreshing ? (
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

      {/* Row 1 Charts: Threat Activity Line Chart + Severity Distribution Donut Chart */}
      <section className="grid min-w-0 gap-6 lg:grid-cols-12">
        <Card className="glass-panel min-w-0 lg:col-span-8">
          <CardHeader className="flex flex-row items-center justify-between">
            <div>
              <CardTitle>Threat Activity Timeline (24h Demo)</CardTitle>
              <CardDescription>
                Correlated alerts from Wazuh SIEM, Snort NIDS, and ML Anomaly Engine
              </CardDescription>
            </div>
            <Badge variant="outline" className="font-mono text-[10px]">
              SYNTHETIC
            </Badge>
          </CardHeader>
          <CardContent className="h-72">
            {isRefreshing ? (
              <Skeleton className="h-full w-full" />
            ) : (
              <ResponsiveContainer width="100%" height="100%">
                <LineChart data={THREAT_ACTIVITY_24H}>
                  <CartesianGrid strokeDasharray="3 3" stroke="var(--border)" />
                  <XAxis dataKey="time" stroke="var(--muted-foreground)" fontSize={11} />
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
                    dataKey="wazuh"
                    name="Wazuh Events"
                    stroke="#00D9FF"
                    strokeWidth={2}
                    dot={false}
                  />
                  <Line
                    type="monotone"
                    dataKey="snort"
                    name="Snort NIDS"
                    stroke="#6366F1"
                    strokeWidth={2}
                    dot={false}
                  />
                  <Line
                    type="monotone"
                    dataKey="mlAnomalies"
                    name="ML Anomalies"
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
            <CardDescription>Breakdown of 820 active demo alerts</CardDescription>
          </CardHeader>
          <CardContent className="h-72">
            {isRefreshing ? (
              <Skeleton className="h-full w-full" />
            ) : (
              <ResponsiveContainer width="100%" height="100%">
                <PieChart>
                  <Pie
                    data={SEVERITY_DISTRIBUTION}
                    dataKey="value"
                    nameKey="name"
                    innerRadius={56}
                    outerRadius={86}
                    paddingAngle={3}
                  >
                    {SEVERITY_DISTRIBUTION.map((entry) => (
                      <Cell key={entry.name} fill={entry.color} />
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

      {/* Row 2 Charts: Incident Status Chart + Network Activity Visualization */}
      <section className="grid min-w-0 gap-6 lg:grid-cols-12">
        <Card className="glass-panel min-w-0 lg:col-span-5">
          <CardHeader>
            <CardTitle>Incident Status Overview</CardTitle>
            <CardDescription>
              Distribution across SOC response lifecycle stages
            </CardDescription>
          </CardHeader>
          <CardContent className="h-64">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={INCIDENT_STATUS_DATA}>
                <CartesianGrid strokeDasharray="3 3" stroke="var(--border)" />
                <XAxis dataKey="status" stroke="var(--muted-foreground)" fontSize={11} />
                <YAxis stroke="var(--muted-foreground)" fontSize={11} />
                <Tooltip
                  contentStyle={{
                    backgroundColor: "var(--card)",
                    borderColor: "var(--border)",
                    borderRadius: "8px",
                    fontSize: "12px",
                  }}
                />
                <Bar dataKey="count" name="Incidents" radius={[6, 6, 0, 0]}>
                  {INCIDENT_STATUS_DATA.map((entry) => (
                    <Cell key={entry.status} fill={entry.fill} />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </CardContent>
        </Card>

        <Card className="glass-panel min-w-0 lg:col-span-7">
          <CardHeader>
            <CardTitle>Network Activity & Blocked Packets</CardTitle>
            <CardDescription>
              Ingress/Egress Mbps and Snort NIDS dropped packet bursts (Demo)
            </CardDescription>
          </CardHeader>
          <CardContent className="h-64">
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={NETWORK_TRAFFIC_DATA}>
                <CartesianGrid strokeDasharray="3 3" stroke="var(--border)" />
                <XAxis dataKey="window" stroke="var(--muted-foreground)" fontSize={11} />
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
                  dataKey="ingressMbps"
                  name="Ingress Mbps"
                  stroke="#00D9FF"
                  fill="#00D9FF"
                  fillOpacity={0.18}
                />
                <Area
                  type="monotone"
                  dataKey="blockedPps"
                  name="Blocked Packets/s"
                  stroke="#EF4444"
                  fill="#EF4444"
                  fillOpacity={0.15}
                />
              </AreaChart>
            </ResponsiveContainer>
          </CardContent>
        </Card>
      </section>

      {/* Recent Security Events Table */}
      <Card className="glass-panel min-w-0">
        <CardHeader className="flex flex-col justify-between gap-3 sm:flex-row sm:items-center">
          <div>
            <CardTitle>Recent Security Events</CardTitle>
            <CardDescription>
              Click Inspect to examine raw JSON/syslog telemetry in JetBrains Mono
            </CardDescription>
          </div>
          <div className="w-full sm:w-64">
            <Input
              placeholder="Filter host, MITRE ID, or event..."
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
                  <TableHead>Event ID</TableHead>
                  <TableHead>Time</TableHead>
                  <TableHead>Source</TableHead>
                  <TableHead>Host</TableHead>
                  <TableHead>Description</TableHead>
                  <TableHead>MITRE</TableHead>
                  <TableHead>Severity</TableHead>
                  <TableHead className="text-right">Action</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {filteredEvents.map((evt) => (
                  <TableRow key={evt.id}>
                    <TableCell className="text-primary font-mono text-xs">
                      {evt.id}
                    </TableCell>
                    <TableCell className="text-muted-foreground font-mono text-xs">
                      {evt.timestamp}
                    </TableCell>
                    <TableCell>
                      <Badge variant="secondary" className="text-[11px]">
                        {evt.source}
                      </Badge>
                    </TableCell>
                    <TableCell className="font-mono text-xs">{evt.host}</TableCell>
                    <TableCell className="max-w-xs truncate text-xs">
                      {evt.eventType}
                    </TableCell>
                    <TableCell className="font-mono text-xs text-[#6366F1]">
                      {evt.mitreId}
                    </TableCell>
                    <TableCell>
                      <SeverityBadge severity={evt.severity} />
                    </TableCell>
                    <TableCell className="text-right">
                      <Button
                        type="button"
                        variant="ghost"
                        size="xs"
                        onClick={() => setSelectedEvent(evt)}
                      >
                        <Eye className="size-3.5" />
                        Inspect
                      </Button>
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </div>
        </CardContent>
      </Card>

      {/* Endpoint Health Status + MITRE ATT&CK Overview */}
      <section className="grid min-w-0 gap-6 lg:grid-cols-12">
        <Card className="glass-panel min-w-0 lg:col-span-6">
          <CardHeader className="flex flex-row items-center justify-between">
            <div>
              <CardTitle>Endpoint Health Status</CardTitle>
              <CardDescription>
                Monitored agents (Wazuh & Snort demo nodes)
              </CardDescription>
            </div>
            <Button variant="ghost" size="xs" asChild>
              <Link href="/dashboard/endpoints">Manage All</Link>
            </Button>
          </CardHeader>
          <CardContent className="grid gap-3 sm:grid-cols-2">
            {MONITORED_ENDPOINTS.map((ep) => (
              <div
                key={ep.id}
                className="border-border bg-background/70 rounded-lg border p-3.5"
              >
                <div className="flex items-center justify-between gap-2">
                  <p className="font-mono text-xs font-semibold">{ep.hostname}</p>
                  <Badge
                    variant={
                      ep.status === "healthy"
                        ? "success"
                        : ep.status === "warning"
                          ? "warning"
                          : "destructive"
                    }
                    className="text-[10px] uppercase"
                  >
                    {ep.status}
                  </Badge>
                </div>
                <p className="text-muted-foreground mt-1 font-mono text-[11px]">
                  {ep.ip} · {ep.os}
                </p>
                <div className="text-muted-foreground mt-3 flex items-center justify-between text-[11px]">
                  <span>CPU: {ep.cpuPercent}%</span>
                  <span>RAM: {ep.memoryPercent}%</span>
                  <span>Alerts: {ep.openAlerts}</span>
                </div>
              </div>
            ))}
          </CardContent>
        </Card>

        <Card className="glass-panel min-w-0 lg:col-span-6">
          <CardHeader className="flex flex-row items-center justify-between">
            <div>
              <CardTitle>MITRE ATT&CK Technique Overview</CardTitle>
              <CardDescription>
                Detection coverage & synthetic hit counts by tactic
              </CardDescription>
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
                  <div className="flex items-center gap-2">
                    <span className="text-muted-foreground font-mono text-[11px]">
                      {item.detections} hits
                    </span>
                    <SeverityBadge severity={item.severity} />
                  </div>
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

      {/* Raw Telemetry Inspector Modal */}
      <Dialog
        open={Boolean(selectedEvent)}
        onOpenChange={(open) => {
          if (!open) setSelectedEvent(null);
        }}
      >
        <DialogContent className="max-w-2xl">
          <DialogHeader>
            <DialogTitle className="flex items-center gap-2">
              <span className="text-primary font-mono">{selectedEvent?.id}</span>
              <span>Event Telemetry Payload</span>
            </DialogTitle>
            <DialogDescription>
              {selectedEvent?.source} · {selectedEvent?.host} ({selectedEvent?.srcIp}) ·{" "}
              {selectedEvent?.mitreId}
            </DialogDescription>
          </DialogHeader>
          {selectedEvent && (
            <div className="space-y-3">
              <pre className="border-border bg-background text-primary max-h-64 overflow-auto rounded-lg border p-4 font-mono text-xs">
                {selectedEvent.rawLog}
              </pre>
              <div className="flex justify-end gap-2">
                <Button
                  variant="outline"
                  size="sm"
                  onClick={() => {
                    toast.success(
                      `Event ${selectedEvent.id} escalated to Incident Queue (Demo)`
                    );
                    setSelectedEvent(null);
                  }}
                >
                  Escalate to Incident
                </Button>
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
