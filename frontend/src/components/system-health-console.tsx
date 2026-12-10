"use client";

import { useCallback, useEffect, useState } from "react";
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  Cpu,
  Database,
  Lock,
  Network,
  RefreshCw,
  Server,
  Shield,
  Terminal,
  Workflow,
} from "lucide-react";
import { motion } from "motion/react";
import {
  Area,
  AreaChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import { getApiBaseUrl, probeBackendHealth, type HealthProbeResult } from "@/lib/api";

interface LatencySample {
  time: string;
  latencyMs: number;
}

const MODULE_META: Record<
  string,
  { label: string; description: string; icon: typeof Shield }
> = {
  supabase_auth: {
    label: "Supabase Auth & RBAC",
    description: "JWT verification & analyst role enforcement",
    icon: Lock,
  },
  ml_anomaly_engine: {
    label: "ML Anomaly Engine",
    description: "Scikit-learn, Pandas & NumPy threat scoring",
    icon: Cpu,
  },
  wazuh_siem: {
    label: "Wazuh SIEM / EDR",
    description: "Host telemetry & active response adapter",
    icon: Server,
  },
  snort_ids: {
    label: "Snort NIDS",
    description: "Network intrusion signature ingestion",
    icon: Network,
  },
  nmap_recon: {
    label: "Nmap Reconnaissance",
    description: "Asset port & service fingerprinting",
    icon: Terminal,
  },
  owasp_zap: {
    label: "OWASP ZAP DAST",
    description: "Automated web application vulnerability scan",
    icon: Shield,
  },
  n8n_playbooks: {
    label: "n8n SOAR Automation",
    description: "Automated triage & containment playbooks",
    icon: Workflow,
  },
};

export function SystemHealthConsole() {
  const [probe, setProbe] = useState<HealthProbeResult | null>(null);
  const [history, setHistory] = useState<LatencySample[]>([]);
  const [isChecking, setIsChecking] = useState<boolean>(true);

  const runHealthCheck = useCallback(async () => {
    setIsChecking(true);
    const result = await probeBackendHealth();
    setProbe(result);
    setHistory((prev) => [
      ...prev.slice(-11),
      { time: result.checkedAt, latencyMs: result.latencyMs },
    ]);
    setIsChecking(false);
  }, []);

  useEffect(() => {
    let active = true;
    void probeBackendHealth().then((result) => {
      if (!active) return;
      setProbe(result);
      setHistory((prev) => [
        ...prev.slice(-11),
        { time: result.checkedAt, latencyMs: result.latencyMs },
      ]);
      setIsChecking(false);
    });
    return () => {
      active = false;
    };
  }, []);

  const isHealthy = Boolean(probe?.ok && probe.data?.status === "healthy");
  const apiBaseUrl = getApiBaseUrl();

  return (
    <div className="bg-background text-foreground relative min-h-screen overflow-hidden">
      {/* Subtle cyber grid backdrop */}
      <div
        aria-hidden
        className="pointer-events-none fixed inset-0 bg-[linear-gradient(to_right,#1e2d471f_1px,transparent_1px),linear-gradient(to_bottom,#1e2d471f_1px,transparent_1px)] bg-[size:40px_40px]"
      />
      <div
        aria-hidden
        className="pointer-events-none fixed -top-40 left-1/2 h-96 w-[42rem] -translate-x-1/2 rounded-full bg-cyan-500/10 blur-3xl"
      />

      <main className="relative mx-auto flex w-full max-w-6xl flex-col gap-6 px-4 py-8 sm:px-6 lg:px-8">
        {/* Top Command Header */}
        <motion.header
          initial={{ opacity: 0, y: -12 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ duration: 0.35 }}
          className="border-border bg-card/85 flex flex-col justify-between gap-4 rounded-2xl border p-6 shadow-xl backdrop-blur-md sm:flex-row sm:items-center"
        >
          <div className="flex items-start gap-4">
            <div className="flex h-12 w-12 shrink-0 items-center justify-center rounded-xl border border-cyan-500/30 bg-cyan-500/10 text-cyan-300">
              <Shield className="h-6 w-6" />
            </div>
            <div>
              <div className="flex flex-wrap items-center gap-2.5">
                <h1 className="text-xl font-bold tracking-tight sm:text-2xl">
                  CyberSentinel AI
                </h1>
                <Badge variant="default">Phase 1 · Foundation</Badge>
              </div>
              <p className="text-muted-foreground mt-1 text-sm">
                An Intelligent Cybersecurity Threat Detection, Incident Response and
                Digital Forensics Framework
              </p>
              <p className="mt-1 font-mono text-xs text-cyan-300/90">
                Detect. Investigate. Respond. Protect.
              </p>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-3">
            <Badge
              variant={isChecking ? "secondary" : isHealthy ? "success" : "destructive"}
              className="gap-1.5 px-3 py-1 text-xs"
            >
              {isChecking ? (
                <RefreshCw className="h-3.5 w-3.5 animate-spin" />
              ) : isHealthy ? (
                <CheckCircle2 className="h-3.5 w-3.5" />
              ) : (
                <AlertTriangle className="h-3.5 w-3.5" />
              )}
              {isChecking
                ? "Probing Backend..."
                : isHealthy
                  ? "Backend Connected"
                  : "Backend Unreachable"}
            </Badge>

            <Button onClick={() => void runHealthCheck()} disabled={isChecking} size="sm">
              <RefreshCw className={`h-4 w-4 ${isChecking ? "animate-spin" : ""}`} />
              Probe /api/v1/health
            </Button>
          </div>
        </motion.header>

        {/* Primary Status Cards */}
        <motion.section
          initial={{ opacity: 0, y: 12 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ duration: 0.4, delay: 0.05 }}
          className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4"
        >
          <Card>
            <CardHeader className="flex flex-row items-center justify-between space-y-0 pb-2">
              <CardTitle className="text-muted-foreground text-xs font-medium">
                API Endpoint Status
              </CardTitle>
              <Activity className="h-4 w-4 text-cyan-400" />
            </CardHeader>
            <CardContent>
              <div className="text-2xl font-bold capitalize">
                {probe?.data?.status ?? (isChecking ? "Checking..." : "Offline")}
              </div>
              <p className="text-muted-foreground mt-1 truncate font-mono text-xs">
                {apiBaseUrl}/api/v1/health
              </p>
            </CardContent>
          </Card>

          <Card>
            <CardHeader className="flex flex-row items-center justify-between space-y-0 pb-2">
              <CardTitle className="text-muted-foreground text-xs font-medium">
                Round-Trip Latency
              </CardTitle>
              <Server className="h-4 w-4 text-cyan-400" />
            </CardHeader>
            <CardContent>
              <div className="text-2xl font-bold">
                {probe ? `${probe.latencyMs} ms` : "—"}
              </div>
              <p className="text-muted-foreground mt-1 text-xs">
                Last probe: {probe?.checkedAt ?? "Pending"}
              </p>
            </CardContent>
          </Card>

          <Card>
            <CardHeader className="flex flex-row items-center justify-between space-y-0 pb-2">
              <CardTitle className="text-muted-foreground text-xs font-medium">
                Database Layer
              </CardTitle>
              <Database className="h-4 w-4 text-cyan-400" />
            </CardHeader>
            <CardContent>
              <div className="text-2xl font-bold">
                {probe?.data?.checks.database === "connected"
                  ? "Connected"
                  : probe?.data?.checks.database === "not_configured"
                    ? "Planned (Ph. 2)"
                    : (probe?.data?.checks.database ?? "Unknown")}
              </div>
              <p className="text-muted-foreground mt-1 text-xs">
                Supabase PostgreSQL target
              </p>
            </CardContent>
          </Card>

          <Card>
            <CardHeader className="flex flex-row items-center justify-between space-y-0 pb-2">
              <CardTitle className="text-muted-foreground text-xs font-medium">
                Backend Runtime
              </CardTitle>
              <Terminal className="h-4 w-4 text-cyan-400" />
            </CardHeader>
            <CardContent>
              <div className="text-2xl font-bold">
                {probe?.data ? `Py ${probe.data.python_version}` : "—"}
              </div>
              <p className="text-muted-foreground mt-1 text-xs">
                {probe?.data
                  ? `Uptime: ${probe.data.uptime_seconds}s · v${probe.data.version}`
                  : "Awaiting API response"}
              </p>
            </CardContent>
          </Card>
        </motion.section>

        {/* Health Telemetry Chart & Live Payload */}
        <section className="grid gap-6 lg:grid-cols-5">
          <Card className="lg:col-span-3">
            <CardHeader>
              <CardTitle>Live Health Probe Latency (ms)</CardTitle>
              <CardDescription>
                Measured client-to-FastAPI round-trip time across recent health checks
              </CardDescription>
            </CardHeader>
            <CardContent className="h-64 w-full pt-2">
              {history.length > 0 ? (
                <ResponsiveContainer width="100%" height="100%">
                  <AreaChart data={history}>
                    <defs>
                      <linearGradient id="latencyFill" x1="0" y1="0" x2="0" y2="1">
                        <stop offset="5%" stopColor="#06b6d4" stopOpacity={0.35} />
                        <stop offset="95%" stopColor="#06b6d4" stopOpacity={0} />
                      </linearGradient>
                    </defs>
                    <CartesianGrid strokeDasharray="3 3" stroke="#1e2d47" />
                    <XAxis
                      dataKey="time"
                      stroke="#8b9bb4"
                      fontSize={11}
                      tickLine={false}
                    />
                    <YAxis stroke="#8b9bb4" fontSize={11} tickLine={false} unit="ms" />
                    <Tooltip
                      contentStyle={{
                        backgroundColor: "#0b1322",
                        borderColor: "#1e2d47",
                        borderRadius: "8px",
                        fontSize: "12px",
                      }}
                    />
                    <Area
                      type="monotone"
                      dataKey="latencyMs"
                      stroke="#06b6d4"
                      strokeWidth={2}
                      fillOpacity={1}
                      fill="url(#latencyFill)"
                    />
                  </AreaChart>
                </ResponsiveContainer>
              ) : (
                <div className="text-muted-foreground flex h-full items-center justify-center text-sm">
                  Collecting initial health probe...
                </div>
              )}
            </CardContent>
          </Card>

          <Card className="lg:col-span-2">
            <CardHeader>
              <CardTitle>Backend Response Payload</CardTitle>
              <CardDescription>
                Raw JSON returned by <code className="font-mono">/api/v1/health</code>
              </CardDescription>
            </CardHeader>
            <CardContent>
              {probe?.error ? (
                <div className="rounded-lg border border-red-500/30 bg-red-500/10 p-4 text-xs text-red-200">
                  <p className="font-semibold">Connection Error</p>
                  <p className="mt-1 font-mono">{probe.error}</p>
                  <p className="mt-2 text-red-300/80">
                    Ensure FastAPI is running on {apiBaseUrl}.
                  </p>
                </div>
              ) : (
                <pre className="border-border bg-background/80 max-h-56 overflow-auto rounded-lg border p-3 font-mono text-xs text-cyan-200">
                  {probe?.data
                    ? JSON.stringify(probe.data, null, 2)
                    : "Waiting for FastAPI response..."}
                </pre>
              )}
            </CardContent>
          </Card>
        </section>

        {/* Planned Architecture Modules */}
        <Card>
          <CardHeader>
            <CardTitle>Platform Module Readiness Roadmap</CardTitle>
            <CardDescription>
              Phase 1 establishes the monorepo, health diagnostics, and planning
              contracts. Security engines and auth activate in Phases 2–4.
            </CardDescription>
          </CardHeader>
          <CardContent className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
            {Object.entries(MODULE_META).map(([key, meta]) => {
              const Icon = meta.icon;
              const status = probe?.data?.planned_modules?.[key] ?? "planned";
              return (
                <div
                  key={key}
                  className="border-border bg-background/60 flex items-start justify-between gap-3 rounded-lg border p-3.5"
                >
                  <div className="flex items-start gap-3">
                    <div className="border-border bg-secondary mt-0.5 rounded-md border p-2 text-cyan-300">
                      <Icon className="h-4 w-4" />
                    </div>
                    <div>
                      <p className="text-sm font-medium">{meta.label}</p>
                      <p className="text-muted-foreground mt-0.5 text-xs">
                        {meta.description}
                      </p>
                    </div>
                  </div>
                  <Badge variant="outline" className="shrink-0 font-mono text-[10px]">
                    {status}
                  </Badge>
                </div>
              );
            })}
          </CardContent>
        </Card>
      </main>
    </div>
  );
}
