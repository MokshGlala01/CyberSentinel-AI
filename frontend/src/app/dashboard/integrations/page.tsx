"use client";

import { useCallback, useEffect, useState } from "react";
import { FlaskConical, Plug, Save } from "lucide-react";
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
import {
  fetchIntegrationsApi,
  upsertIntegrationApi,
  type IntegrationRecord,
} from "@/lib/api";

const SUPPORTED_PROVIDERS: Array<{
  provider: string;
  label: string;
  description: string;
  defaultUrl: string;
  phaseNote: string;
}> = [
  {
    provider: "wazuh",
    label: "Wazuh SIEM / EDR",
    description: "Host intrusion, syscheck FIM, and log ingestion connector.",
    defaultUrl: "https://localhost:55000",
    phaseNote: "Adapter Ready",
  },
  {
    provider: "snort",
    label: "Snort NIDS",
    description: "Network intrusion detection fast-alert and JSON ingestion.",
    defaultUrl: "https://localhost:8443/snort",
    phaseNote: "Adapter Ready",
  },
  {
    provider: "nmap",
    label: "Nmap Reconnaissance",
    description: "Authorized internal network discovery scanner worker.",
    defaultUrl: "http://security-lab:9100",
    phaseNote: "Phase 6 Scanner Worker",
  },
  {
    provider: "owasp_zap",
    label: "OWASP ZAP DAST",
    description: "Automated web application vulnerability scanning target API.",
    defaultUrl: "http://security-lab:8080",
    phaseNote: "Phase 6 Scanner Worker",
  },
  {
    provider: "n8n",
    label: "n8n SOAR Automation",
    description: "Webhook orchestrator for human-approved response playbooks.",
    defaultUrl: "http://localhost:5678/webhook",
    phaseNote: "Phase 6 SOAR Worker",
  },
  {
    provider: "slack",
    label: "Slack SOC Escalations",
    description: "High-severity incident and containment approval notifications.",
    defaultUrl: "https://hooks.slack.com/services/EXAMPLE",
    phaseNote: "Webhook Connector",
  },
];

export default function IntegrationsPage() {
  const { accessToken, activeOrgId, activeRole, isDemoMode } = useAuth();
  const [connectors, setConnectors] = useState<
    Record<string, { endpoint_url: string; is_enabled: boolean }>
  >(() =>
    Object.fromEntries(
      SUPPORTED_PROVIDERS.map((p) => [
        p.provider,
        { endpoint_url: p.defaultUrl, is_enabled: p.provider === "wazuh" },
      ])
    )
  );
  const [savingProvider, setSavingProvider] = useState<string | null>(null);

  const isAdmin = isDemoMode || activeRole === "administrator";

  const loadConnectors = useCallback(async () => {
    if (isDemoMode || !accessToken || !activeOrgId) return;
    const res = await fetchIntegrationsApi(accessToken, activeOrgId);
    if (!res.ok || !res.data) return;

    const mapFromDb: Record<string, IntegrationRecord> = {};
    for (const item of res.data) {
      mapFromDb[item.provider] = item;
    }

    setConnectors((prev) => {
      const next = { ...prev };
      for (const p of SUPPORTED_PROVIDERS) {
        const dbRow = mapFromDb[p.provider];
        if (dbRow) {
          next[p.provider] = {
            endpoint_url: dbRow.endpoint_url ?? "",
            is_enabled: dbRow.is_enabled,
          };
        }
      }
      return next;
    });
  }, [accessToken, activeOrgId, isDemoMode]);

  useEffect(() => {
    const id = requestAnimationFrame(() => {
      void loadConnectors();
    });
    return () => cancelAnimationFrame(id);
  }, [loadConnectors]);

  const handleSave = async (provider: string) => {
    const entry = connectors[provider];
    if (!entry) return;

    if (isDemoMode || !accessToken) {
      toast.success(`Updated '${provider}' configuration preview (Demo Mode)`);
      return;
    }

    setSavingProvider(provider);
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
    setSavingProvider(null);

    if (!res.ok) {
      toast.error(res.error ?? "Failed to save integration setting");
      return;
    }
    toast.success(`Saved '${provider}' integration configuration`);
    await loadConnectors();
  };

  return (
    <div className="space-y-6">
      <div>
        <h2 className="font-heading text-xl font-bold">
          Integrations &amp; Live Backend Health
        </h2>
        <p className="text-muted-foreground text-xs">
          Real-time FastAPI `/api/v1/health` probe paired with organization-scoped sensor
          and SOAR connector configuration.
        </p>
      </div>

      <SystemHealthConsole />

      <div className="space-y-3">
        <div className="flex flex-col justify-between gap-2 sm:flex-row sm:items-center">
          <div>
            <h3 className="font-heading text-base font-bold">
              Organization Integration Connectors
            </h3>
            <p className="text-muted-foreground text-xs">
              Managed via `GET/PUT /api/v1/integrations` (Administrator write permissions
              required in live mode).
            </p>
          </div>
          {(isDemoMode || !accessToken) && (
            <Badge variant="warning" className="w-fit gap-1 font-mono text-[10px]">
              <FlaskConical className="size-3" />
              DEMO CONFIG PREVIEW
            </Badge>
          )}
        </div>

        <div className="grid gap-4 md:grid-cols-2 lg:grid-cols-3">
          {SUPPORTED_PROVIDERS.map((meta) => {
            const state = connectors[meta.provider] ?? {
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
                        setConnectors((prev) => ({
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
                          setConnectors((prev) => ({
                            ...prev,
                            [meta.provider]: {
                              ...state,
                              is_enabled: e.target.checked,
                            },
                          }))
                        }
                        className="size-3.5 rounded"
                      />
                      Enable connector
                    </label>
                    {isAdmin && (
                      <Button
                        size="xs"
                        disabled={savingProvider === meta.provider}
                        onClick={() => void handleSave(meta.provider)}
                      >
                        <Save className="size-3" />
                        {savingProvider === meta.provider ? "Saving..." : "Save"}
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
