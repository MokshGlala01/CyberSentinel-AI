"use client";

import { useEffect, useState } from "react";
import { HardDrive, Lock, Radio, Unlock } from "lucide-react";
import { toast } from "sonner";

import { useAuth } from "@/components/auth/auth-context";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import { MONITORED_ENDPOINTS } from "@/data/demo-soc-data";
import {
  fetchAgentsApi,
  fetchAssetsApi,
  type AgentRecord,
  type AssetRecord,
} from "@/lib/api";

export default function EndpointsPage() {
  const { accessToken, activeOrgId, isDemoMode } = useAuth();
  const [endpoints, setEndpoints] = useState(MONITORED_ENDPOINTS);
  const [liveAssets, setLiveAssets] = useState<AssetRecord[] | null>(null);
  const [liveAgents, setLiveAgents] = useState<AgentRecord[]>([]);

  useEffect(() => {
    if (isDemoMode || !accessToken || !activeOrgId) {
      return;
    }
    let active = true;
    void Promise.all([
      fetchAssetsApi(accessToken, activeOrgId),
      fetchAgentsApi(accessToken, activeOrgId),
    ]).then(([assetsRes, agentsRes]) => {
      if (!active) return;
      if (assetsRes.ok && assetsRes.data) {
        setLiveAssets(assetsRes.data);
      }
      if (agentsRes.ok && agentsRes.data) {
        setLiveAgents(agentsRes.data);
      }
    });
    return () => {
      active = false;
    };
  }, [accessToken, activeOrgId, isDemoMode]);

  const toggleIsolation = (id: string) => {
    setEndpoints((prev) =>
      prev.map((ep) => {
        if (ep.id !== id) return ep;
        const nextStatus = ep.status === "isolated" ? "healthy" : "isolated";
        toast.info(
          `${ep.hostname} ${nextStatus === "isolated" ? "isolated" : "restored"} (Demo)`,
          {
            description: "Live Wazuh active-response containment connects in Phase 5.",
          }
        );
        return { ...ep, status: nextStatus };
      })
    );
  };

  return (
    <div className="space-y-6">
      <div>
        <h2 className="font-heading text-xl font-bold">
          Monitored Endpoints &amp; Agents
        </h2>
        <p className="text-muted-foreground text-xs">
          {liveAssets
            ? `Database-backed inventory (${liveAssets.length} assets, ${liveAgents.length} sensor agents).`
            : "Managed servers, workstations, and edge gateways (Demo agent inventory)."}
        </p>
      </div>

      {liveAssets ? (
        <div className="space-y-6">
          <div className="grid gap-4 md:grid-cols-2">
            {liveAssets.length === 0 ? (
              <Card className="glass-panel text-muted-foreground p-6 text-xs">
                No assets registered in this organization yet. Administrators can register
                assets via `POST /api/v1/assets`.
              </Card>
            ) : (
              liveAssets.map((asset) => (
                <Card key={asset.id} className="glass-panel">
                  <CardHeader className="flex flex-row items-start justify-between gap-2">
                    <div className="flex items-start gap-3">
                      <div className="border-primary/30 bg-primary/10 text-primary flex size-10 items-center justify-center rounded-lg border">
                        <HardDrive className="size-5" />
                      </div>
                      <div>
                        <CardTitle className="font-mono text-base">
                          {asset.hostname}
                        </CardTitle>
                        <CardDescription className="font-mono text-xs">
                          {asset.ip_address} · {asset.os_family ?? asset.asset_type}
                        </CardDescription>
                      </div>
                    </div>
                    <Badge
                      variant={
                        asset.status === "active"
                          ? "success"
                          : asset.status === "isolated"
                            ? "destructive"
                            : "warning"
                      }
                      className="uppercase"
                    >
                      {asset.status}
                    </Badge>
                  </CardHeader>
                  <CardContent className="text-muted-foreground flex items-center justify-between font-mono text-xs">
                    <span>Type: {asset.asset_type}</span>
                    <span>Criticality: {asset.criticality}</span>
                  </CardContent>
                </Card>
              ))
            )}
          </div>

          {liveAgents.length > 0 && (
            <Card className="glass-panel">
              <CardHeader>
                <CardTitle className="flex items-center gap-2 text-base">
                  <Radio className="size-4 text-[#00D9FF]" />
                  Registered Security Agents ({liveAgents.length})
                </CardTitle>
              </CardHeader>
              <CardContent className="grid gap-3 sm:grid-cols-2">
                {liveAgents.map((agent) => (
                  <div
                    key={agent.id}
                    className="border-border bg-background/60 flex items-center justify-between rounded-lg border p-3 font-mono text-xs"
                  >
                    <div>
                      <p className="text-foreground font-semibold">{agent.agent_name}</p>
                      <p className="text-muted-foreground">
                        {agent.agent_type} · {agent.external_agent_id}
                      </p>
                    </div>
                    <Badge variant="outline" className="uppercase">
                      {agent.status}
                    </Badge>
                  </div>
                ))}
              </CardContent>
            </Card>
          )}
        </div>
      ) : (
        <div className="grid gap-4 md:grid-cols-2">
          {endpoints.map((ep) => (
            <Card key={ep.id} className="glass-panel">
              <CardHeader className="flex flex-row items-start justify-between gap-2">
                <div className="flex items-start gap-3">
                  <div className="border-primary/30 bg-primary/10 text-primary flex size-10 items-center justify-center rounded-lg border">
                    <HardDrive className="size-5" />
                  </div>
                  <div>
                    <CardTitle className="font-mono text-base">{ep.hostname}</CardTitle>
                    <CardDescription className="font-mono text-xs">
                      {ep.ip} · {ep.os}
                    </CardDescription>
                  </div>
                </div>
                <Badge
                  variant={
                    ep.status === "healthy"
                      ? "success"
                      : ep.status === "warning"
                        ? "warning"
                        : "destructive"
                  }
                  className="uppercase"
                >
                  {ep.status}
                </Badge>
              </CardHeader>

              <CardContent className="space-y-4">
                <div className="border-border bg-background/60 grid grid-cols-3 gap-2 rounded-lg border p-3 font-mono text-xs">
                  <div>
                    <p className="text-muted-foreground">CPU</p>
                    <p className="font-semibold">{ep.cpuPercent}%</p>
                  </div>
                  <div>
                    <p className="text-muted-foreground">Memory</p>
                    <p className="font-semibold">{ep.memoryPercent}%</p>
                  </div>
                  <div>
                    <p className="text-muted-foreground">Heartbeat</p>
                    <p className="font-semibold">{ep.lastHeartbeat}</p>
                  </div>
                </div>

                <div className="flex items-center justify-between">
                  <span className="text-muted-foreground font-mono text-xs">
                    Agent: {ep.agentVersion}
                  </span>
                  <Button
                    size="xs"
                    variant={ep.status === "isolated" ? "outline" : "destructive"}
                    onClick={() => toggleIsolation(ep.id)}
                  >
                    {ep.status === "isolated" ? (
                      <>
                        <Unlock className="size-3.5" />
                        Restore Host (Demo)
                      </>
                    ) : (
                      <>
                        <Lock className="size-3.5" />
                        Isolate Host (Demo)
                      </>
                    )}
                  </Button>
                </div>
              </CardContent>
            </Card>
          ))}
        </div>
      )}
    </div>
  );
}
