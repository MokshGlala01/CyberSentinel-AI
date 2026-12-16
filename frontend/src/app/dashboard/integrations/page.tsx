"use client";

import { useCallback, useEffect, useState } from "react";
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  Download,
  FlaskConical,
  Lock,
  Plug,
  RefreshCw,
  Save,
  Shield,
  Terminal,
  Upload,
} from "lucide-react";
import { toast } from "sonner";

import { useAuth } from "@/components/auth/auth-context";
import { SystemHealthConsole } from "@/components/system-health-console";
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
import { DEMO_INTEGRATION_STATUSES } from "@/data/phase7-demo-data";
import {
  fetchIntegrationsApi,
  fetchIntegrationsStatusApi,
  importSnortSampleApi,
  importWazuhSampleApi,
  ingestSnortAlertsApi,
  syncWazuhLiveApi,
  testWazuhConnectionApi,
  updateIntegrationConfigApi,
  upsertIntegrationApi,
  type IntegrationConnectorStatusRecord,
  type IntegrationRecord,
} from "@/lib/api";

const SECONDARY_PROVIDERS: Array<{
  provider: string;
  label: string;
  description: string;
  defaultUrl: string;
  phaseNote: string;
}> = [
  {
    provider: "nmap",
    label: "Nmap Reconnaissance",
    description: "Authorized internal network discovery scanner worker.",
    defaultUrl: "http://security-lab:9100",
    phaseNote: "Planned Scanner Worker",
  },
  {
    provider: "owasp_zap",
    label: "OWASP ZAP DAST",
    description: "Automated web application vulnerability scanning target API.",
    defaultUrl: "http://security-lab:8080",
    phaseNote: "Planned Scanner Worker",
  },
  {
    provider: "n8n",
    label: "n8n SOAR Automation",
    description: "Webhook orchestrator for human-approved response playbooks.",
    defaultUrl: "http://localhost:5678/webhook",
    phaseNote: "Planned SOAR Worker",
  },
  {
    provider: "slack",
    label: "Slack SOC Escalations",
    description: "High-severity incident and containment approval notifications.",
    defaultUrl: "https://hooks.slack.com/services/EXAMPLE",
    phaseNote: "Webhook Connector",
  },
];

const SEVERITY_OPTIONS = ["info", "low", "medium", "high", "critical"] as const;

function connectionBadgeVariant(status: string) {
  if (status === "healthy") return "success" as const;
  if (status === "configured") return "secondary" as const;
  if (status === "error") return "destructive" as const;
  return "warning" as const;
}

export default function IntegrationsPage() {
  const { accessToken, activeOrgId, activeRole, isDemoMode } = useAuth();
  const [sensorStatuses, setSensorStatuses] = useState<
    IntegrationConnectorStatusRecord[]
  >(DEMO_INTEGRATION_STATUSES);
  const [secondaryConnectors, setSecondaryConnectors] = useState<
    Record<string, { endpoint_url: string; is_enabled: boolean }>
  >(() =>
    Object.fromEntries(
      SECONDARY_PROVIDERS.map((p) => [
        p.provider,
        { endpoint_url: p.defaultUrl, is_enabled: false },
      ])
    )
  );
  const [snortRawInput, setSnortRawInput] = useState(
    "12/16-09:15:00.123456  [**] [1:2010935:3] ET POLICY Suspicious Lab DNS Query [**] [Classification: Potentially Bad Traffic] [Priority: 2] {UDP} 192.168.56.20:51234 -> 198.51.100.53:53"
  );
  const [wazuhPolling, setWazuhPolling] = useState(60);
  const [snortPolling, setSnortPolling] = useState(30);
  const [snortSeverityMap, setSnortSeverityMap] = useState<Record<string, string>>({
    "1": "critical",
    "2": "high",
    "3": "medium",
    "4": "low",
  });
  const [busyAction, setBusyAction] = useState<string | null>(null);

  const isAdmin = isDemoMode || activeRole === "administrator";
  const isAnalystOrAdmin =
    isDemoMode || activeRole === "administrator" || activeRole === "soc_analyst";

  const loadAll = useCallback(async () => {
    if (isDemoMode || !accessToken || !activeOrgId) {
      setSensorStatuses(DEMO_INTEGRATION_STATUSES);
      return;
    }

    const [statusRes, listRes] = await Promise.all([
      fetchIntegrationsStatusApi(accessToken, activeOrgId),
      fetchIntegrationsApi(accessToken, activeOrgId),
    ]);

    if (statusRes.ok && statusRes.data) {
      setSensorStatuses(statusRes.data);
      const wz = statusRes.data.find((s) => s.provider === "wazuh");
      const sn = statusRes.data.find((s) => s.provider === "snort");
      if (wz) setWazuhPolling(wz.polling_interval_seconds || 60);
      if (sn) {
        setSnortPolling(sn.polling_interval_seconds || 30);
        if (sn.severity_mapping && Object.keys(sn.severity_mapping).length > 0) {
          setSnortSeverityMap(sn.severity_mapping);
        }
      }
    }

    if (listRes.ok && listRes.data) {
      const mapFromDb: Record<string, IntegrationRecord> = {};
      for (const item of listRes.data) mapFromDb[item.provider] = item;
      setSecondaryConnectors((prev) => {
        const next = { ...prev };
        for (const p of SECONDARY_PROVIDERS) {
          const row = mapFromDb[p.provider];
          if (row) {
            next[p.provider] = {
              endpoint_url: row.endpoint_url ?? "",
              is_enabled: row.is_enabled,
            };
          }
        }
        return next;
      });
    }
  }, [accessToken, activeOrgId, isDemoMode]);

  useEffect(() => {
    const id = requestAnimationFrame(() => {
      void loadAll();
    });
    return () => cancelAnimationFrame(id);
  }, [loadAll]);

  const wazuhStatus =
    sensorStatuses.find((s) => s.provider === "wazuh") ?? DEMO_INTEGRATION_STATUSES[0];
  const snortStatus =
    sensorStatuses.find((s) => s.provider === "snort") ?? DEMO_INTEGRATION_STATUSES[1];
  const allRecentLogs = [
    ...(wazuhStatus?.recent_logs ?? []),
    ...(snortStatus?.recent_logs ?? []),
  ].sort((a, b) => (a.created_at < b.created_at ? 1 : -1));

  const runDemoPreview = (label: string) => {
    toast.success(`${label} executed in Demo Preview mode.`);
  };

  const handleTestWazuh = async () => {
    if (isDemoMode || !accessToken) {
      runDemoPreview("Wazuh connection health test");
      return;
    }
    setBusyAction("wazuh-test");
    const res = await testWazuhConnectionApi(accessToken, activeOrgId);
    setBusyAction(null);
    if (!res.ok || !res.data) {
      toast.error(res.error ?? "Wazuh health check request failed");
      return;
    }
    if (res.data.status === "success") {
      toast.success(res.data.message);
    } else {
      toast.error(res.data.error_message ?? res.data.message);
    }
    await loadAll();
  };

  const handleSyncWazuhLive = async () => {
    if (isDemoMode || !accessToken) {
      runDemoPreview("Wazuh incremental live sync");
      return;
    }
    setBusyAction("wazuh-sync");
    const res = await syncWazuhLiveApi(
      accessToken,
      { max_events: 100, sync_agents: true, sync_vulnerabilities: true },
      activeOrgId
    );
    setBusyAction(null);
    if (!res.ok || !res.data) {
      toast.error(res.error ?? "Wazuh live sync failed");
      return;
    }
    if (res.data.status === "error") {
      toast.error(res.data.error_message ?? res.data.message);
    } else {
      toast.success(res.data.message);
    }
    await loadAll();
  };

  const handleImportWazuhSample = async () => {
    if (isDemoMode || !accessToken) {
      runDemoPreview("Wazuh offline sample fallback import");
      return;
    }
    setBusyAction("wazuh-sample");
    const res = await importWazuhSampleApi(accessToken, activeOrgId);
    setBusyAction(null);
    if (!res.ok || !res.data) {
      toast.error(res.error ?? "Wazuh sample import failed");
      return;
    }
    toast.success(res.data.message);
    await loadAll();
  };

  const handleImportSnortSample = async () => {
    if (isDemoMode || !accessToken) {
      runDemoPreview("Snort offline sample fallback import");
      return;
    }
    setBusyAction("snort-sample");
    const res = await importSnortSampleApi(accessToken, activeOrgId);
    setBusyAction(null);
    if (!res.ok || !res.data) {
      toast.error(res.error ?? "Snort sample import failed");
      return;
    }
    toast.success(res.data.message);
    await loadAll();
  };

  const handleIngestSnortManual = async () => {
    if (!snortRawInput.trim()) {
      toast.error("Provide Snort JSON or fast-alert text lines first.");
      return;
    }
    if (isDemoMode || !accessToken) {
      runDemoPreview("Snort structured alert ingestion");
      return;
    }
    setBusyAction("snort-ingest");
    const res = await ingestSnortAlertsApi(
      accessToken,
      { raw_content: snortRawInput, log_format: "auto", ingest_source_type: "live" },
      activeOrgId
    );
    setBusyAction(null);
    if (!res.ok || !res.data) {
      toast.error(res.error ?? "Snort ingestion failed");
      return;
    }
    if (res.data.status === "error") {
      toast.error(res.data.error_message ?? res.data.message);
    } else {
      toast.success(res.data.message);
    }
    await loadAll();
  };

  const handleSaveSensorConfig = async (provider: "wazuh" | "snort") => {
    if (isDemoMode || !accessToken) {
      runDemoPreview(`Saved ${provider} polling & mapping config`);
      return;
    }
    setBusyAction(`${provider}-save`);
    const res = await updateIntegrationConfigApi(
      accessToken,
      provider,
      provider === "wazuh"
        ? {
            is_enabled: true,
            endpoint_url: wazuhStatus.endpoint_url,
            polling_interval_seconds: wazuhPolling,
          }
        : {
            is_enabled: true,
            endpoint_url: snortStatus.endpoint_url,
            polling_interval_seconds: snortPolling,
            severity_mapping: snortSeverityMap,
          },
      activeOrgId
    );
    setBusyAction(null);
    if (!res.ok) {
      toast.error(res.error ?? `Failed to save ${provider} settings`);
      return;
    }
    toast.success(`Saved ${provider.toUpperCase()} connector configuration.`);
    await loadAll();
  };

  const handleSaveSecondary = async (provider: string) => {
    const entry = secondaryConnectors[provider];
    if (!entry) return;
    if (isDemoMode || !accessToken) {
      runDemoPreview(`Saved '${provider}' connector`);
      return;
    }
    setBusyAction(`sec-${provider}`);
    const res = await upsertIntegrationApi(
      accessToken,
      provider,
      {
        endpoint_url: entry.endpoint_url.trim() || null,
        is_enabled: entry.is_enabled,
        config: { managed_via: "dashboard_ui" },
      },
      activeOrgId
    );
    setBusyAction(null);
    if (!res.ok) {
      toast.error(res.error ?? "Failed to save integration setting");
      return;
    }
    toast.success(`Saved '${provider}' integration configuration.`);
    await loadAll();
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col justify-between gap-3 sm:flex-row sm:items-center">
        <div>
          <h2 className="font-heading text-xl font-bold">
            Wazuh SIEM, Snort IDS &amp; Connector Health
          </h2>
          <p className="text-muted-foreground text-xs">
            Least-privilege TLS-verified Wazuh Indexer &amp; Server API sync, Snort IDS
            log ingestion, polling intervals, and offline sample fallbacks.
          </p>
        </div>
        {(isDemoMode || !accessToken) && (
          <Badge variant="warning" className="w-fit gap-1 font-mono text-[10px]">
            <FlaskConical className="size-3" />
            DEMO CONFIG PREVIEW
          </Badge>
        )}
      </div>

      <SystemHealthConsole />

      {/* Phase 7 Primary Sensor Connectors: Wazuh & Snort */}
      <div className="grid gap-4 lg:grid-cols-2">
        {/* Wazuh Connector Card */}
        <Card className="glass-panel flex flex-col justify-between">
          <CardHeader className="pb-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <Shield className="size-4 text-[#00D9FF]" />
                <CardTitle className="text-sm">{wazuhStatus.display_name}</CardTitle>
              </div>
              <div className="flex items-center gap-1.5">
                <Badge variant="outline" className="gap-1 font-mono text-[10px]">
                  <Lock className="size-3 text-emerald-400" />
                  {wazuhStatus.tls_mode === "custom_ca"
                    ? "Custom CA TLS"
                    : "System CA TLS"}
                </Badge>
                <Badge
                  variant={connectionBadgeVariant(wazuhStatus.connection_status)}
                  className="font-mono text-[10px] uppercase"
                >
                  {wazuhStatus.connection_status}
                </Badge>
              </div>
            </div>
            <CardDescription className="text-xs">
              Indexer (`9200`) for alerts, syscheck FIM &amp; auth telemetry; Server API
              (`55000`) for JWT agent &amp; CVE sync. Secrets live only in server env
              vars.
            </CardDescription>
          </CardHeader>

          <CardContent className="space-y-4">
            <div className="bg-background/40 grid grid-cols-2 gap-2 rounded-lg border border-white/10 p-3 font-mono text-[11px]">
              <div>
                <span className="text-muted-foreground block text-[10px]">
                  Indexer URL
                </span>
                <span className="block truncate">
                  {wazuhStatus.endpoint_url ?? "Not set (backend/.env)"}
                </span>
              </div>
              <div>
                <span className="text-muted-foreground block text-[10px]">
                  Server API URL
                </span>
                <span className="block truncate">
                  {wazuhStatus.secondary_url ?? "Not set (backend/.env)"}
                </span>
              </div>
              <div>
                <span className="text-muted-foreground block text-[10px]">
                  Credentials
                </span>
                <span>
                  {wazuhStatus.credentials_configured
                    ? "Configured (Server Env)"
                    : "Pending Lab Credentials"}
                </span>
              </div>
              <div>
                <span className="text-muted-foreground block text-[10px]">Last Sync</span>
                <span>
                  {wazuhStatus.last_sync_at
                    ? new Date(wazuhStatus.last_sync_at).toLocaleString()
                    : "Never"}
                </span>
              </div>
            </div>

            {wazuhStatus.last_error && (
              <div className="flex items-start gap-2 rounded-lg border border-red-500/30 bg-red-500/10 p-2.5 text-xs text-red-200">
                <AlertTriangle className="mt-0.5 size-4 shrink-0 text-red-400" />
                <span className="break-all">{wazuhStatus.last_error}</span>
              </div>
            )}

            <div className="grid grid-cols-5 gap-2 text-center font-mono text-[11px]">
              <div className="rounded border border-white/10 p-2">
                <div className="text-muted-foreground text-[10px]">Received</div>
                <div className="font-bold">{wazuhStatus.stats.events_received ?? 0}</div>
              </div>
              <div className="rounded border border-white/10 p-2">
                <div className="text-muted-foreground text-[10px]">Inserted</div>
                <div className="font-bold text-emerald-400">
                  {wazuhStatus.stats.events_inserted ?? 0}
                </div>
              </div>
              <div className="rounded border border-white/10 p-2">
                <div className="text-muted-foreground text-[10px]">Duplicates</div>
                <div className="font-bold text-amber-400">
                  {wazuhStatus.stats.duplicates_skipped ?? 0}
                </div>
              </div>
              <div className="rounded border border-white/10 p-2">
                <div className="text-muted-foreground text-[10px]">Agents</div>
                <div className="font-bold text-[#00D9FF]">
                  {wazuhStatus.stats.agents_synced ?? 0}
                </div>
              </div>
              <div className="rounded border border-white/10 p-2">
                <div className="text-muted-foreground text-[10px]">CVEs</div>
                <div className="font-bold text-indigo-400">
                  {wazuhStatus.stats.vulnerabilities_synced ?? 0}
                </div>
              </div>
            </div>

            <div className="flex flex-wrap items-center gap-2">
              <label className="text-muted-foreground font-mono text-[10px] uppercase">
                Polling Interval (sec)
              </label>
              <Input
                type="number"
                min={10}
                max={86400}
                value={wazuhPolling}
                disabled={!isAdmin}
                onChange={(e) => setWazuhPolling(Number(e.target.value) || 60)}
                className="h-7 w-24 font-mono text-xs"
              />
              {isAdmin && (
                <Button
                  size="xs"
                  variant="outline"
                  disabled={busyAction === "wazuh-save"}
                  onClick={() => void handleSaveSensorConfig("wazuh")}
                >
                  <Save className="size-3" />
                  Save Interval
                </Button>
              )}
            </div>

            {isAnalystOrAdmin && (
              <div className="flex flex-wrap gap-2 border-t border-white/10 pt-3">
                <Button
                  size="xs"
                  variant="outline"
                  disabled={busyAction === "wazuh-test"}
                  onClick={() => void handleTestWazuh()}
                >
                  <CheckCircle2 className="size-3" />
                  {busyAction === "wazuh-test" ? "Testing TLS..." : "Test Connection"}
                </Button>
                <Button
                  size="xs"
                  disabled={busyAction === "wazuh-sync"}
                  onClick={() => void handleSyncWazuhLive()}
                >
                  <RefreshCw className="size-3" />
                  {busyAction === "wazuh-sync" ? "Syncing..." : "Sync Live Telemetry"}
                </Button>
                <Button
                  size="xs"
                  variant="secondary"
                  disabled={busyAction === "wazuh-sample"}
                  onClick={() => void handleImportWazuhSample()}
                >
                  <Download className="size-3" />
                  {busyAction === "wazuh-sample"
                    ? "Importing..."
                    : "Import Sample Logs (Fallback)"}
                </Button>
              </div>
            )}
          </CardContent>
        </Card>

        {/* Snort IDS Connector Card */}
        <Card className="glass-panel flex flex-col justify-between">
          <CardHeader className="pb-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <Activity className="size-4 text-[#00D9FF]" />
                <CardTitle className="text-sm">{snortStatus.display_name}</CardTitle>
              </div>
              <Badge
                variant={connectionBadgeVariant(snortStatus.connection_status)}
                className="font-mono text-[10px] uppercase"
              >
                {snortStatus.connection_status}
              </Badge>
            </div>
            <CardDescription className="text-xs">
              Structured JSON &amp; Snort fast-alert parsing (`gid:sid:rev`), protocol
              &amp; IP extraction, configurable priority severity mapping, and duplicate
              guard.
            </CardDescription>
          </CardHeader>

          <CardContent className="space-y-4">
            <div className="grid grid-cols-3 gap-2 text-center font-mono text-[11px]">
              <div className="rounded border border-white/10 p-2">
                <div className="text-muted-foreground text-[10px]">Received</div>
                <div className="font-bold">{snortStatus.stats.events_received ?? 0}</div>
              </div>
              <div className="rounded border border-white/10 p-2">
                <div className="text-muted-foreground text-[10px]">Inserted</div>
                <div className="font-bold text-emerald-400">
                  {snortStatus.stats.events_inserted ?? 0}
                </div>
              </div>
              <div className="rounded border border-white/10 p-2">
                <div className="text-muted-foreground text-[10px]">Duplicates</div>
                <div className="font-bold text-amber-400">
                  {snortStatus.stats.duplicates_skipped ?? 0}
                </div>
              </div>
            </div>

            {snortStatus.last_error && (
              <div className="flex items-start gap-2 rounded-lg border border-red-500/30 bg-red-500/10 p-2.5 text-xs text-red-200">
                <AlertTriangle className="mt-0.5 size-4 shrink-0 text-red-400" />
                <span className="break-all">{snortStatus.last_error}</span>
              </div>
            )}

            <div className="space-y-1.5">
              <div className="flex items-center justify-between">
                <span className="text-muted-foreground font-mono text-[10px] uppercase">
                  Snort Priority → Severity Map
                </span>
                <div className="flex items-center gap-2">
                  <span className="text-muted-foreground font-mono text-[10px]">
                    Poll (sec)
                  </span>
                  <Input
                    type="number"
                    min={10}
                    max={86400}
                    value={snortPolling}
                    disabled={!isAdmin}
                    onChange={(e) => setSnortPolling(Number(e.target.value) || 30)}
                    className="h-6 w-20 font-mono text-[11px]"
                  />
                </div>
              </div>
              <div className="grid grid-cols-4 gap-2">
                {["1", "2", "3", "4"].map((prio) => (
                  <div key={prio} className="rounded border border-white/10 p-1.5">
                    <span className="text-muted-foreground block font-mono text-[10px]">
                      Prio {prio}
                    </span>
                    <select
                      aria-label={`Snort Priority ${prio} Severity`}
                      disabled={!isAdmin}
                      value={snortSeverityMap[prio] ?? "medium"}
                      onChange={(e) =>
                        setSnortSeverityMap((prev) => ({
                          ...prev,
                          [prio]: e.target.value,
                        }))
                      }
                      className="bg-background mt-0.5 w-full rounded border border-white/10 px-1 py-0.5 font-mono text-[11px]"
                    >
                      {SEVERITY_OPTIONS.map((opt) => (
                        <option key={opt} value={opt}>
                          {opt}
                        </option>
                      ))}
                    </select>
                  </div>
                ))}
              </div>
              {isAdmin && (
                <Button
                  size="xs"
                  variant="outline"
                  disabled={busyAction === "snort-save"}
                  onClick={() => void handleSaveSensorConfig("snort")}
                >
                  <Save className="size-3" />
                  Save Snort Mapping
                </Button>
              )}
            </div>

            {isAnalystOrAdmin && (
              <div className="space-y-2 border-t border-white/10 pt-3">
                <textarea
                  value={snortRawInput}
                  onChange={(e) => setSnortRawInput(e.target.value)}
                  rows={2}
                  placeholder="Paste Snort JSON or fast-alert lines..."
                  className="bg-background/60 w-full rounded-md border border-white/10 px-3 py-2 font-mono text-[11px] focus:ring-1 focus:ring-[#00D9FF] focus:outline-none"
                />
                <div className="flex flex-wrap gap-2">
                  <Button
                    size="xs"
                    disabled={busyAction === "snort-ingest"}
                    onClick={() => void handleIngestSnortManual()}
                  >
                    <Upload className="size-3" />
                    {busyAction === "snort-ingest"
                      ? "Ingesting..."
                      : "Ingest Snort Alert"}
                  </Button>
                  <Button
                    size="xs"
                    variant="secondary"
                    disabled={busyAction === "snort-sample"}
                    onClick={() => void handleImportSnortSample()}
                  >
                    <Download className="size-3" />
                    {busyAction === "snort-sample"
                      ? "Importing..."
                      : "Import Sample Logs (Fallback)"}
                  </Button>
                </div>
              </div>
            )}
          </CardContent>
        </Card>
      </div>

      {/* Sync Run Audit History */}
      <Card className="glass-panel">
        <CardHeader className="pb-2">
          <div className="flex items-center gap-2">
            <Terminal className="size-4 text-[#00D9FF]" />
            <CardTitle className="text-sm">Recent Sensor Synchronization Logs</CardTitle>
          </div>
          <CardDescription className="text-xs">
            Append-only log of Wazuh and Snort health checks, live polls, and offline
            sample fallback runs.
          </CardDescription>
        </CardHeader>
        <CardContent className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead>
              <tr className="text-muted-foreground border-b border-white/10 font-mono text-[10px] uppercase">
                <th className="py-2 pr-3">Provider</th>
                <th className="py-2 pr-3">Mode</th>
                <th className="py-2 pr-3">Status</th>
                <th className="py-2 pr-3">Received</th>
                <th className="py-2 pr-3">Inserted</th>
                <th className="py-2 pr-3">Duplicates</th>
                <th className="py-2 pr-3">Timestamp</th>
                <th className="py-2">Notes / Error</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-white/5 font-mono text-[11px]">
              {allRecentLogs.length === 0 ? (
                <tr>
                  <td colSpan={8} className="text-muted-foreground py-4 text-center">
                    No synchronization runs recorded yet for this organization.
                  </td>
                </tr>
              ) : (
                allRecentLogs.slice(0, 10).map((log) => (
                  <tr key={log.id}>
                    <td className="py-2 pr-3 uppercase">{log.provider}</td>
                    <td className="py-2 pr-3">{log.sync_mode}</td>
                    <td className="py-2 pr-3">
                      <Badge
                        variant={
                          log.status === "success"
                            ? "success"
                            : log.status === "partial"
                              ? "warning"
                              : "destructive"
                        }
                        className="font-mono text-[10px]"
                      >
                        {log.status}
                      </Badge>
                    </td>
                    <td className="py-2 pr-3">{log.events_received}</td>
                    <td className="py-2 pr-3 text-emerald-400">{log.events_inserted}</td>
                    <td className="py-2 pr-3 text-amber-400">{log.duplicates_skipped}</td>
                    <td className="text-muted-foreground py-2 pr-3">
                      {new Date(log.created_at).toLocaleString()}
                    </td>
                    <td className="text-muted-foreground max-w-xs truncate py-2">
                      {log.error_message ?? "OK"}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </CardContent>
      </Card>

      {/* Secondary / Roadmap Connectors */}
      <div className="space-y-3">
        <div>
          <h3 className="font-heading text-base font-bold">
            Additional Platform Connectors
          </h3>
          <p className="text-muted-foreground text-xs">
            Managed via `GET/PUT /api/v1/integrations` (Administrator write permissions
            required in live mode).
          </p>
        </div>

        <div className="grid gap-4 md:grid-cols-2 lg:grid-cols-4">
          {SECONDARY_PROVIDERS.map((meta) => {
            const state = secondaryConnectors[meta.provider] ?? {
              endpoint_url: meta.defaultUrl,
              is_enabled: false,
            };
            return (
              <Card
                key={meta.provider}
                className="glass-panel flex flex-col justify-between"
              >
                <CardHeader className="pb-3">
                  <div className="flex items-center justify-between gap-2">
                    <div className="flex items-center gap-2">
                      <Plug className="size-4 text-[#00D9FF]" />
                      <CardTitle className="text-sm">{meta.label}</CardTitle>
                    </div>
                    <Badge
                      variant={state.is_enabled ? "success" : "outline"}
                      className="font-mono text-[10px]"
                    >
                      {state.is_enabled ? "ENABLED" : "DISABLED"}
                    </Badge>
                  </div>
                  <CardDescription className="text-xs">
                    {meta.description}
                  </CardDescription>
                </CardHeader>
                <CardContent className="space-y-3">
                  <div className="space-y-1">
                    <label className="text-muted-foreground font-mono text-[10px] uppercase">
                      Endpoint URL ({meta.phaseNote})
                    </label>
                    <Input
                      value={state.endpoint_url}
                      disabled={!isAdmin}
                      onChange={(e) =>
                        setSecondaryConnectors((prev) => ({
                          ...prev,
                          [meta.provider]: {
                            ...state,
                            endpoint_url: e.target.value,
                          },
                        }))
                      }
                      className="h-8 font-mono text-xs"
                    />
                  </div>
                  <div className="flex items-center justify-between pt-1">
                    <label className="flex cursor-pointer items-center gap-2 text-xs">
                      <input
                        type="checkbox"
                        checked={state.is_enabled}
                        disabled={!isAdmin}
                        onChange={(e) =>
                          setSecondaryConnectors((prev) => ({
                            ...prev,
                            [meta.provider]: {
                              ...state,
                              is_enabled: e.target.checked,
                            },
                          }))
                        }
                        className="size-3.5 rounded"
                      />
                      Enable
                    </label>
                    {isAdmin && (
                      <Button
                        size="xs"
                        disabled={busyAction === `sec-${meta.provider}`}
                        onClick={() => void handleSaveSecondary(meta.provider)}
                      >
                        <Save className="size-3" />
                        Save
                      </Button>
                    )}
                  </div>
                </CardContent>
              </Card>
            );
          })}
        </div>
      </div>
    </div>
  );
}
