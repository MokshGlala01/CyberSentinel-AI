"use client";

import { useCallback, useEffect, useState } from "react";
import {
  Activity,
  Cpu,
  FlaskConical,
  Info,
  Network,
  Radio,
  RefreshCw,
  Server,
  ShieldAlert,
} from "lucide-react";
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";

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
import { DEMO_NETWORK_OVERVIEW } from "@/data/phase7-demo-data";
import {
  fetchNetworkOverviewApi,
  type NetworkOverviewRecord,
  type NetworkTopologyNodeRecord,
} from "@/lib/api";

function getStatusVariant(status: string) {
  if (status === "online" || status === "active") return "success" as const;
  if (status === "degraded") return "warning" as const;
  if (status === "offline") return "destructive" as const;
  return "outline" as const;
}

export default function NetworkPage() {
  const { accessToken, activeOrgId, isDemoMode } = useAuth();
  const [selectedDatasetMode, setSelectedDatasetMode] = useState<"live" | "demo">("live");
  const [data, setData] = useState<NetworkOverviewRecord>(DEMO_NETWORK_OVERVIEW);
  const [loading, setLoading] = useState(false);

  const effectiveMode: "live" | "demo" = isDemoMode ? "demo" : selectedDatasetMode;

  const loadOverview = useCallback(async () => {
    if (isDemoMode || !accessToken || !activeOrgId) {
      setData(DEMO_NETWORK_OVERVIEW);
      return;
    }
    setLoading(true);
    const res = await fetchNetworkOverviewApi(accessToken, activeOrgId, effectiveMode);
    setLoading(false);
    if (res.ok && res.data) {
      setData(res.data);
    }
  }, [accessToken, activeOrgId, effectiveMode, isDemoMode]);

  useEffect(() => {
    const id = requestAnimationFrame(() => {
      void loadOverview();
    });
    return () => cancelAnimationFrame(id);
  }, [loadOverview]);

  // Compute deterministic coordinates for observed topology graph (no fabricated links)
  const sensors = data.topology_nodes.filter((n) => n.node_type === "sensor");
  const assets = data.topology_nodes.filter((n) => n.node_type === "asset");
  const peers = data.topology_nodes.filter(
    (n) => n.node_type === "external_ip" || n.node_type === "internal_ip"
  );

  const coords: Record<
    string,
    { x: number; y: number; node: NetworkTopologyNodeRecord }
  > = {};
  const placeColumn = (list: NetworkTopologyNodeRecord[], x: number, height: number) => {
    const count = Math.max(list.length, 1);
    list.forEach((node, idx) => {
      const y = ((idx + 1) * height) / (count + 1);
      coords[node.id] = { x, y, node };
    });
  };
  const svgHeight = Math.max(
    240,
    Math.max(sensors.length, assets.length, peers.length, 2) * 72
  );
  placeColumn(sensors, 140, svgHeight);
  placeColumn(assets, 420, svgHeight);
  placeColumn(peers, 700, svgHeight);

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="font-heading text-xl font-bold">
            Network Monitoring &amp; Sensor Health
          </h2>
          <p className="text-muted-foreground text-xs">
            Registered assets, connected Wazuh &amp; Snort agents, observed protocol
            telemetry, and verified asset-to-IP relationships.
          </p>
        </div>
        <div className="flex items-center gap-2">
          {!isDemoMode && accessToken && (
            <div className="flex items-center rounded-md border border-white/10 p-0.5 font-mono text-[10px]">
              <button
                type="button"
                onClick={() => setSelectedDatasetMode("live")}
                className={`rounded px-2 py-1 ${
                  effectiveMode === "live"
                    ? "bg-[#00D9FF]/20 text-[#00D9FF]"
                    : "text-muted-foreground"
                }`}
              >
                LIVE / IMPORTED
              </button>
              <button
                type="button"
                onClick={() => setSelectedDatasetMode("demo")}
                className={`rounded px-2 py-1 ${
                  effectiveMode === "demo"
                    ? "bg-amber-500/20 text-amber-300"
                    : "text-muted-foreground"
                }`}
              >
                SYNTHETIC
              </button>
            </div>
          )}
          {effectiveMode === "demo" ? (
            <Badge variant="warning" className="gap-1 font-mono text-[10px]">
              <FlaskConical className="size-3" />
              DEMO TOPOLOGY
            </Badge>
          ) : data.has_live_sensor_telemetry ? (
            <Badge variant="success" className="gap-1 font-mono text-[10px]">
              <Radio className="size-3" />
              LIVE SENSOR TELEMETRY
            </Badge>
          ) : (
            <Badge variant="secondary" className="gap-1 font-mono text-[10px]">
              <Info className="size-3" />
              {data.has_imported_sample_telemetry ? "IMPORTED SAMPLES" : "NO LIVE SENSOR"}
            </Badge>
          )}
          <Button
            size="xs"
            variant="outline"
            disabled={loading}
            onClick={() => void loadOverview()}
          >
            <RefreshCw className="size-3" />
            Refresh
          </Button>
        </div>
      </div>

      {/* Honest Telemetry Coverage Notice */}
      <div className="glass-panel flex items-start gap-2.5 rounded-xl border border-[#00D9FF]/25 bg-[#00D9FF]/5 p-3 text-xs">
        <Info className="mt-0.5 size-4 shrink-0 text-[#00D9FF]" />
        <p className="text-muted-foreground">{data.monitoring_notice}</p>
      </div>

      {/* KPI Row */}
      <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <Card className="glass-panel">
          <CardHeader className="pb-2">
            <CardTitle className="text-muted-foreground flex items-center justify-between text-xs font-medium">
              Registered Assets
              <Server className="size-4 text-[#00D9FF]" />
            </CardTitle>
          </CardHeader>
          <CardContent>
            <div className="font-heading text-2xl font-bold">
              {data.summary.total_assets}
            </div>
            <p className="text-muted-foreground text-[11px]">
              Endpoints &amp; infrastructure hosts
            </p>
          </CardContent>
        </Card>

        <Card className="glass-panel">
          <CardHeader className="pb-2">
            <CardTitle className="text-muted-foreground flex items-center justify-between text-xs font-medium">
              Connected Agents / Sensors
              <Cpu className="size-4 text-emerald-400" />
            </CardTitle>
          </CardHeader>
          <CardContent>
            <div className="font-heading text-2xl font-bold">
              {data.summary.online_agents}{" "}
              <span className="text-muted-foreground text-sm font-normal">
                / {data.summary.total_agents} online
              </span>
            </div>
            <p className="text-muted-foreground text-[11px]">
              {data.summary.offline_agents} offline reported
            </p>
          </CardContent>
        </Card>

        <Card className="glass-panel">
          <CardHeader className="pb-2">
            <CardTitle className="text-muted-foreground flex items-center justify-between text-xs font-medium">
              Observed Network Events
              <ShieldAlert className="size-4 text-amber-400" />
            </CardTitle>
          </CardHeader>
          <CardContent>
            <div className="font-heading text-2xl font-bold">
              {data.summary.observed_network_events}
            </div>
            <p className="text-muted-foreground text-[11px]">
              Across {data.summary.total_events_analyzed} analyzed records
            </p>
          </CardContent>
        </Card>

        <Card className="glass-panel">
          <CardHeader className="pb-2">
            <CardTitle className="text-muted-foreground flex items-center justify-between text-xs font-medium">
              Verified Topology Edges
              <Network className="size-4 text-indigo-400" />
            </CardTitle>
          </CardHeader>
          <CardContent>
            <div className="font-heading text-2xl font-bold">
              {data.summary.observed_edges}
            </div>
            <p className="text-muted-foreground text-[11px]">
              Derived strictly from sensor &amp; asset bindings
            </p>
          </CardContent>
        </Card>
      </div>

      {/* Charts Row: Event Trends + Protocol Distribution */}
      <div className="grid gap-4 lg:grid-cols-2">
        <Card className="glass-panel">
          <CardHeader>
            <CardTitle className="text-base">Observed Sensor Event Trends</CardTitle>
            <CardDescription className="text-xs">
              Hourly breakdown of observed network &amp; endpoint security events vs
              high/critical detections.
            </CardDescription>
          </CardHeader>
          <CardContent className="h-64 w-full">
            {data.event_trends.length === 0 ? (
              <div className="text-muted-foreground flex h-full items-center justify-center text-xs">
                No observed event trend data in current mode.
              </div>
            ) : (
              <ResponsiveContainer width="100%" height="100%">
                <AreaChart data={data.event_trends}>
                  <CartesianGrid strokeDasharray="3 3" stroke="rgba(148,163,184,0.12)" />
                  <XAxis dataKey="bucket" tick={{ fontSize: 11, fill: "#94A3B8" }} />
                  <YAxis tick={{ fontSize: 11, fill: "#94A3B8" }} allowDecimals={false} />
                  <Tooltip
                    contentStyle={{
                      backgroundColor: "#0D1424",
                      borderColor: "rgba(148,163,184,0.2)",
                      borderRadius: "8px",
                    }}
                  />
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
                    dataKey="high_critical"
                    name="High / Critical"
                    stroke="#EF4444"
                    fill="#EF4444"
                    fillOpacity={0.22}
                  />
                </AreaChart>
              </ResponsiveContainer>
            )}
          </CardContent>
        </Card>

        <Card className="glass-panel">
          <CardHeader>
            <CardTitle className="text-base">Protocol Distribution</CardTitle>
            <CardDescription className="text-xs">
              Transport &amp; application protocols observed in ingested Snort &amp; Wazuh
              records.
            </CardDescription>
          </CardHeader>
          <CardContent className="h-64 w-full">
            {data.protocol_distribution.length === 0 ? (
              <div className="text-muted-foreground flex h-full items-center justify-center text-xs">
                No protocol counts observed yet.
              </div>
            ) : (
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={data.protocol_distribution}>
                  <CartesianGrid strokeDasharray="3 3" stroke="rgba(148,163,184,0.12)" />
                  <XAxis dataKey="protocol" tick={{ fontSize: 11, fill: "#94A3B8" }} />
                  <YAxis tick={{ fontSize: 11, fill: "#94A3B8" }} allowDecimals={false} />
                  <Tooltip
                    contentStyle={{
                      backgroundColor: "#0D1424",
                      borderColor: "rgba(148,163,184,0.2)",
                      borderRadius: "8px",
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
      </div>

      {/* Observed Topology Graph */}
      <Card className="glass-panel">
        <CardHeader>
          <div className="flex items-center justify-between gap-2">
            <div>
              <CardTitle className="text-base">
                Known Asset &amp; Observed Traffic Topology
              </CardTitle>
              <CardDescription className="text-xs">
                Displays only verified agent-to-asset bindings (`monitors`) and IPs seen
                in logged events (`observed_traffic`). Unmonitored links are never
                guessed.
              </CardDescription>
            </div>
            <div className="hidden gap-3 font-mono text-[10px] sm:flex">
              <span className="flex items-center gap-1 text-[#00D9FF]">
                ● Sensor Agents
              </span>
              <span className="flex items-center gap-1 text-emerald-400">
                ● Registered Assets
              </span>
              <span className="flex items-center gap-1 text-amber-400">
                ● Observed Peer IPs
              </span>
            </div>
          </div>
        </CardHeader>
        <CardContent>
          {data.topology_nodes.length === 0 ? (
            <div className="text-muted-foreground rounded-lg border border-dashed border-white/10 py-10 text-center text-xs">
              No topology nodes yet. Register assets, sync Wazuh agents, or ingest Snort
              alerts to visualize observed relationships.
            </div>
          ) : (
            <div className="overflow-x-auto rounded-lg border border-white/10 bg-[#070B14]/70 p-2">
              <svg
                viewBox={`0 0 840 ${svgHeight}`}
                className="h-auto w-full min-w-[680px]"
                role="img"
                aria-label="Observed network and asset relationship topology"
              >
                {data.topology_edges.map((edge, idx) => {
                  const s = coords[edge.source];
                  const t = coords[edge.target];
                  if (!s || !t) return null;
                  const stroke =
                    edge.relation === "monitors"
                      ? "#00D9FF"
                      : edge.max_severity === "critical" || edge.max_severity === "high"
                        ? "#EF4444"
                        : "#6366F1";
                  return (
                    <g key={`${edge.source}-${edge.target}-${idx}`}>
                      <line
                        x1={s.x}
                        y1={s.y}
                        x2={t.x}
                        y2={t.y}
                        stroke={stroke}
                        strokeWidth={edge.relation === "monitors" ? 1.5 : 2}
                        strokeDasharray={edge.relation === "monitors" ? "4 3" : undefined}
                        strokeOpacity={0.75}
                      />
                      <text
                        x={(s.x + t.x) / 2}
                        y={(s.y + t.y) / 2 - 4}
                        fill="#94A3B8"
                        fontSize="10"
                        textAnchor="middle"
                        fontFamily="monospace"
                      >
                        {edge.protocol ?? edge.relation} ({edge.event_count})
                      </text>
                    </g>
                  );
                })}

                {Object.values(coords).map(({ x, y, node }) => {
                  const color =
                    node.node_type === "sensor"
                      ? "#00D9FF"
                      : node.node_type === "asset"
                        ? "#22C55E"
                        : "#F59E0B";
                  return (
                    <g key={node.id}>
                      <rect
                        x={x - 95}
                        y={y - 20}
                        width={190}
                        height={40}
                        rx={8}
                        fill="#111827"
                        stroke={color}
                        strokeWidth={1.4}
                      />
                      <text
                        x={x}
                        y={y - 2}
                        fill="#F8FAFC"
                        fontSize="11"
                        fontWeight="600"
                        textAnchor="middle"
                      >
                        {node.label.slice(0, 24)}
                      </text>
                      <text
                        x={x}
                        y={y + 12}
                        fill="#94A3B8"
                        fontSize="10"
                        textAnchor="middle"
                        fontFamily="monospace"
                      >
                        {node.ip_address ?? node.node_type}
                      </text>
                    </g>
                  );
                })}
              </svg>
            </div>
          )}
        </CardContent>
      </Card>

      {/* Sensor Health & Agents + Registered Assets */}
      <div className="grid gap-4 lg:grid-cols-2">
        <Card className="glass-panel">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <Activity className="size-4 text-[#00D9FF]" />
              Sensor &amp; Agent Health
            </CardTitle>
            <CardDescription className="text-xs">
              Live heartbeat status across Wazuh host agents and Snort IDS collectors.
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-4">
            {data.sensor_health.length > 0 && (
              <div className="grid grid-cols-2 gap-2 sm:grid-cols-3">
                {data.sensor_health.map((s) => (
                  <div
                    key={s.sensor_type}
                    className="rounded-lg border border-white/10 p-2.5 font-mono text-xs"
                  >
                    <div className="text-muted-foreground text-[10px] uppercase">
                      {s.sensor_type}
                    </div>
                    <div className="mt-1 font-bold">
                      {s.online} online / {s.total} total
                    </div>
                  </div>
                ))}
              </div>
            )}

            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="text-muted-foreground border-b border-white/10 font-mono text-[10px] uppercase">
                    <th className="py-2 pr-3">Agent</th>
                    <th className="py-2 pr-3">Type</th>
                    <th className="py-2 pr-3">IP</th>
                    <th className="py-2">Status</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-white/5 font-mono text-[11px]">
                  {data.agents.length === 0 ? (
                    <tr>
                      <td colSpan={4} className="text-muted-foreground py-4 text-center">
                        No agents registered yet.
                      </td>
                    </tr>
                  ) : (
                    data.agents.map((ag) => (
                      <tr key={ag.id}>
                        <td className="py-2 pr-3">
                          <div className="font-semibold">{ag.agent_name}</div>
                          <div className="text-muted-foreground text-[10px]">
                            ID {ag.external_agent_id}{" "}
                            {ag.version ? `• ${ag.version}` : ""}
                          </div>
                        </td>
                        <td className="py-2 pr-3 uppercase">{ag.agent_type}</td>
                        <td className="py-2 pr-3">{ag.ip_address ?? "—"}</td>
                        <td className="py-2">
                          <Badge
                            variant={getStatusVariant(ag.status)}
                            className="font-mono text-[10px] uppercase"
                          >
                            {ag.status}
                          </Badge>
                        </td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          </CardContent>
        </Card>

        <Card className="glass-panel">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <Server className="size-4 text-emerald-400" />
              Registered Assets
            </CardTitle>
            <CardDescription className="text-xs">
              Hosts and endpoints inventoried in the active organization.
            </CardDescription>
          </CardHeader>
          <CardContent className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="text-muted-foreground border-b border-white/10 font-mono text-[10px] uppercase">
                  <th className="py-2 pr-3">Hostname</th>
                  <th className="py-2 pr-3">IP Address</th>
                  <th className="py-2 pr-3">OS / Type</th>
                  <th className="py-2">Criticality</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-white/5 font-mono text-[11px]">
                {data.assets.length === 0 ? (
                  <tr>
                    <td colSpan={4} className="text-muted-foreground py-4 text-center">
                      No assets registered yet.
                    </td>
                  </tr>
                ) : (
                  data.assets.map((asset) => (
                    <tr key={asset.id}>
                      <td className="py-2 pr-3 font-semibold">{asset.hostname}</td>
                      <td className="py-2 pr-3">{asset.ip_address}</td>
                      <td className="text-muted-foreground py-2 pr-3">
                        {asset.os_family ?? asset.asset_type}
                      </td>
                      <td className="py-2">
                        <SeverityBadge
                          severity={
                            asset.criticality as
                              "info" | "low" | "medium" | "high" | "critical"
                          }
                        />
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </CardContent>
        </Card>
      </div>

      {/* Observed Network Events Table */}
      <Card className="glass-panel">
        <CardHeader>
          <CardTitle className="text-base">
            Observed Network &amp; Sensor Events
          </CardTitle>
          <CardDescription className="text-xs">
            Normalized Snort IDS &amp; Wazuh telemetry sorted newest-first, preserving
            live vs imported origin labels.
          </CardDescription>
        </CardHeader>
        <CardContent className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead>
              <tr className="text-muted-foreground border-b border-white/10 font-mono text-[10px] uppercase">
                <th className="py-2 pr-3">Source</th>
                <th className="py-2 pr-3">Flow</th>
                <th className="py-2 pr-3">Proto</th>
                <th className="py-2 pr-3">Rule</th>
                <th className="py-2 pr-3">Severity</th>
                <th className="py-2 pr-3">Origin</th>
                <th className="py-2">Description</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-white/5 font-mono text-[11px]">
              {data.observed_events.length === 0 ? (
                <tr>
                  <td colSpan={7} className="text-muted-foreground py-4 text-center">
                    No observed network events available yet.
                  </td>
                </tr>
              ) : (
                data.observed_events.map((ev) => (
                  <tr key={ev.id}>
                    <td className="py-2 pr-3 uppercase">{ev.source}</td>
                    <td className="py-2 pr-3">
                      {ev.source_ip ?? ev.hostname ?? "—"} → {ev.destination_ip ?? "—"}
                    </td>
                    <td className="py-2 pr-3">{ev.protocol ?? "—"}</td>
                    <td className="py-2 pr-3">{ev.rule_id ?? "—"}</td>
                    <td className="py-2 pr-3">
                      <SeverityBadge
                        severity={
                          ev.severity as "info" | "low" | "medium" | "high" | "critical"
                        }
                      />
                    </td>
                    <td className="py-2 pr-3">
                      <Badge variant="outline" className="font-mono text-[10px]">
                        {ev.ingest_source_type}
                      </Badge>
                    </td>
                    <td className="text-muted-foreground max-w-md truncate py-2">
                      {ev.description}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </CardContent>
      </Card>
    </div>
  );
}
