"use client";

import Link from "next/link";
import { useCallback, useEffect, useState } from "react";
import { FlaskConical, HardDrive, Lock, Plus, Radio, Unlock } from "lucide-react";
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
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { MONITORED_ENDPOINTS } from "@/data/demo-soc-data";
import {
  authorizeAssetApi,
  createAssetApi,
  fetchAgentsApi,
  fetchAssetsApi,
  registerAgentApi,
  type AgentRecord,
  type AssetRecord,
} from "@/lib/api";

export default function EndpointsPage() {
  const { accessToken, activeOrgId, activeRole, isDemoMode } = useAuth();
  const [endpoints, setEndpoints] = useState(MONITORED_ENDPOINTS);
  const [liveAssets, setLiveAssets] = useState<AssetRecord[] | null>(null);
  const [liveAgents, setLiveAgents] = useState<AgentRecord[]>([]);

  // Registration dialogs
  const [assetOpen, setAssetOpen] = useState(false);
  const [hostname, setHostname] = useState("");
  const [ipAddress, setIpAddress] = useState("192.0.2.60");
  const [osFamily, setOsFamily] = useState("Ubuntu 24.04 LTS");
  const [assetType, setAssetType] = useState<
    "server" | "workstation" | "firewall" | "container" | "web_app" | "cloud"
  >("server");
  const [criticality, setCriticality] = useState<"low" | "medium" | "high" | "critical">(
    "high"
  );

  const [agentOpen, setAgentOpen] = useState(false);
  const [agentName, setAgentName] = useState("");
  const [agentType, setAgentType] = useState<"wazuh" | "snort" | "custom">("wazuh");
  const [externalAgentId, setExternalAgentId] = useState("");
  const [saving, setSaving] = useState(false);

  const isAdmin = isDemoMode || activeRole === "administrator";

  const loadInventory = useCallback(async () => {
    if (isDemoMode || !accessToken || !activeOrgId) {
      return;
    }
    const [assetsRes, agentsRes] = await Promise.all([
      fetchAssetsApi(accessToken, activeOrgId),
      fetchAgentsApi(accessToken, activeOrgId),
    ]);
    if (assetsRes.ok && assetsRes.data) setLiveAssets(assetsRes.data);
    if (agentsRes.ok && agentsRes.data) setLiveAgents(agentsRes.data);
  }, [accessToken, activeOrgId, isDemoMode]);

  useEffect(() => {
    const id = requestAnimationFrame(() => {
      void loadInventory();
    });
    return () => cancelAnimationFrame(id);
  }, [loadInventory]);

  const toggleIsolation = (id: string) => {
    setEndpoints((prev) =>
      prev.map((ep) => {
        if (ep.id !== id) return ep;
        const nextStatus = ep.status === "isolated" ? "healthy" : "isolated";
        toast.info(
          `${ep.hostname} ${nextStatus === "isolated" ? "simulated isolation active" : "restored"} (Demo)`,
          {
            description:
              "Use Incident Response Playbooks for simulated or human-approved containment.",
          }
        );
        return { ...ep, status: nextStatus };
      })
    );
  };

  const handleRegisterAsset = async () => {
    if (!hostname.trim() || !ipAddress.trim()) {
      toast.error("Hostname and IP address are required.");
      return;
    }
    setSaving(true);
    if (isDemoMode || !accessToken) {
      setEndpoints((prev) => [
        {
          id: `EP-DEMO-${Date.now()}`,
          hostname: hostname.trim(),
          ip: ipAddress.trim(),
          os: osFamily.trim() || assetType,
          agentVersion: "4.9.1",
          status: "healthy",
          cpuPercent: 18,
          memoryPercent: 42,
          lastHeartbeat: "Just now",
          openAlerts: 0,
        },
        ...prev,
      ]);
      setSaving(false);
      setAssetOpen(false);
      setHostname("");
      toast.success("Registered asset in Demo Mode inventory");
      return;
    }

    const res = await createAssetApi(
      accessToken,
      {
        hostname: hostname.trim(),
        ip_address: ipAddress.trim(),
        os_family: osFamily.trim() || undefined,
        asset_type: assetType,
        criticality,
      },
      activeOrgId
    );
    setSaving(false);
    if (!res.ok) {
      toast.error(res.error ?? "Failed to register asset");
      return;
    }
    setAssetOpen(false);
    setHostname("");
    toast.success("Asset registered in PostgreSQL inventory");
    await loadInventory();
  };

  const handleRegisterAgent = async () => {
    if (!agentName.trim() || !externalAgentId.trim()) {
      toast.error("Agent name and external ID are required.");
      return;
    }
    setSaving(true);
    if (isDemoMode || !accessToken) {
      setSaving(false);
      setAgentOpen(false);
      toast.success(
        `Registered sensor agent '${agentName.trim()}' (${agentType}) (Demo Mode)`
      );
      setAgentName("");
      setExternalAgentId("");
      return;
    }

    const res = await registerAgentApi(
      accessToken,
      {
        agent_name: agentName.trim(),
        agent_type: agentType,
        external_agent_id: externalAgentId.trim(),
        status: "online",
      },
      activeOrgId
    );
    setSaving(false);
    if (!res.ok) {
      toast.error(res.error ?? "Failed to register sensor agent");
      return;
    }
    setAgentOpen(false);
    setAgentName("");
    setExternalAgentId("");
    toast.success("Registered security sensor agent");
    await loadInventory();
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col justify-between gap-3 sm:flex-row sm:items-center">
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

        <div className="flex flex-wrap gap-2">
          <Button asChild size="sm" variant="outline">
            <Link href="/dashboard/incidents">Playbook Containment</Link>
          </Button>
          {isAdmin && (
            <>
              <Button size="sm" variant="outline" onClick={() => setAgentOpen(true)}>
                <Radio className="size-3.5" />
                Register Agent
              </Button>
              <Button size="sm" onClick={() => setAssetOpen(true)}>
                <Plus className="size-3.5" />
                Register Asset
              </Button>
            </>
          )}
        </div>
      </div>

      {(isDemoMode || !accessToken) && (
        <div className="flex items-center gap-2 rounded-lg border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-xs text-amber-500">
          <FlaskConical className="size-4 shrink-0" />
          <span>
            <strong>Demo Mode Active:</strong> Isolation toggles simulate host containment
            state only; use Incident Response Playbooks for auditable containment
            workflows.
          </span>
        </div>
      )}

      {liveAssets ? (
        <div className="space-y-6">
          <div className="grid gap-4 md:grid-cols-2">
            {liveAssets.length === 0 ? (
              <Card className="glass-panel text-muted-foreground p-6 text-xs">
                No assets registered in this organization yet. Administrators can click
                &ldquo;Register Asset&rdquo; above to add monitored hosts.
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
                  <CardContent className="flex flex-wrap items-center justify-between gap-2 font-mono text-xs">
                    <div className="text-muted-foreground flex gap-3">
                      <span>Type: {asset.asset_type}</span>
                      <span>Criticality: {asset.criticality}</span>
                    </div>
                    <div className="flex items-center gap-2">
                      <Badge
                        variant={asset.authorization_confirmed ? "success" : "warning"}
                        className="text-[10px]"
                      >
                        {asset.authorization_confirmed
                          ? "AUTHORIZED"
                          : "UNCONFIRMED OWNERSHIP"}
                      </Badge>
                      {isAdmin && !asset.authorization_confirmed && accessToken && (
                        <Button
                          size="xs"
                          variant="outline"
                          onClick={() => {
                            void authorizeAssetApi(
                              accessToken,
                              asset.id,
                              {
                                ownership_confirmed: true,
                                authorization_confirmed: true,
                                authorization_notes: "Authorized via Assets console",
                              },
                              activeOrgId
                            ).then((res) => {
                              if (!res.ok) {
                                toast.error(res.error ?? "Authorization failed");
                              } else {
                                toast.success(
                                  `Confirmed ownership for '${asset.hostname}'.`
                                );
                                void loadInventory();
                              }
                            });
                          }}
                        >
                          Authorize
                        </Button>
                      )}
                    </div>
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
                <div className="grid grid-cols-3 gap-2 text-xs">
                  <div className="border-border bg-background/60 rounded-md border p-2.5">
                    <p className="text-muted-foreground">Agent</p>
                    <p className="font-mono font-semibold">{ep.agentVersion}</p>
                  </div>
                  <div className="border-border bg-background/60 rounded-md border p-2.5">
                    <p className="text-muted-foreground">CPU / RAM</p>
                    <p className="font-mono font-semibold">
                      {ep.cpuPercent}% / {ep.memoryPercent}%
                    </p>
                  </div>
                  <div className="border-border bg-background/60 rounded-md border p-2.5">
                    <p className="text-muted-foreground">Open Alerts</p>
                    <p className="font-mono font-semibold text-[#F59E0B]">
                      {ep.openAlerts}
                    </p>
                  </div>
                </div>

                <div className="flex items-center justify-between">
                  <span className="text-muted-foreground font-mono text-[11px]">
                    Heartbeat: {ep.lastHeartbeat}
                  </span>
                  <Button
                    size="xs"
                    variant={ep.status === "isolated" ? "outline" : "destructive"}
                    onClick={() => toggleIsolation(ep.id)}
                  >
                    {ep.status === "isolated" ? (
                      <>
                        <Unlock className="size-3.5" />
                        Release (Sim)
                      </>
                    ) : (
                      <>
                        <Lock className="size-3.5" />
                        Simulate Isolate
                      </>
                    )}
                  </Button>
                </div>
              </CardContent>
            </Card>
          ))}
        </div>
      )}

      {/* Register Asset Dialog */}
      <Dialog open={assetOpen} onOpenChange={setAssetOpen}>
        <DialogContent className="max-w-md">
          <DialogHeader>
            <DialogTitle className="font-heading text-base">
              Register Monitored Asset
            </DialogTitle>
            <DialogDescription className="text-xs">
              Registered endpoints enable correlation rule matching across organization
              hosts.
            </DialogDescription>
          </DialogHeader>
          <div className="space-y-3">
            <div className="space-y-1">
              <label className="text-xs font-medium">Hostname</label>
              <Input
                value={hostname}
                onChange={(e) => setHostname(e.target.value)}
                placeholder="e.g., test-ubuntu"
              />
            </div>
            <div className="grid grid-cols-2 gap-2">
              <div className="space-y-1">
                <label className="text-xs font-medium">IP Address</label>
                <Input
                  value={ipAddress}
                  onChange={(e) => setIpAddress(e.target.value)}
                  placeholder="192.0.2.50"
                />
              </div>
              <div className="space-y-1">
                <label className="text-xs font-medium">OS Family</label>
                <Input
                  value={osFamily}
                  onChange={(e) => setOsFamily(e.target.value)}
                  placeholder="Ubuntu 24.04 LTS"
                />
              </div>
            </div>
            <div className="grid grid-cols-2 gap-2">
              <div className="space-y-1">
                <label className="text-xs font-medium">Asset Type</label>
                <select
                  value={assetType}
                  onChange={(e) =>
                    setAssetType(
                      e.target.value as
                        | "server"
                        | "workstation"
                        | "firewall"
                        | "container"
                        | "web_app"
                        | "cloud"
                    )
                  }
                  className="border-input bg-background h-9 w-full rounded-md border px-2 text-xs"
                >
                  <option value="server">Server</option>
                  <option value="workstation">Workstation</option>
                  <option value="firewall">Firewall</option>
                  <option value="container">Container</option>
                  <option value="web_app">Web App</option>
                  <option value="cloud">Cloud</option>
                </select>
              </div>
              <div className="space-y-1">
                <label className="text-xs font-medium">Criticality</label>
                <select
                  value={criticality}
                  onChange={(e) =>
                    setCriticality(
                      e.target.value as "low" | "medium" | "high" | "critical"
                    )
                  }
                  className="border-input bg-background h-9 w-full rounded-md border px-2 text-xs"
                >
                  <option value="critical">Critical</option>
                  <option value="high">High</option>
                  <option value="medium">Medium</option>
                  <option value="low">Low</option>
                </select>
              </div>
            </div>
            <div className="flex justify-end gap-2 pt-2">
              <Button variant="outline" size="sm" onClick={() => setAssetOpen(false)}>
                Cancel
              </Button>
              <Button
                size="sm"
                disabled={saving}
                onClick={() => void handleRegisterAsset()}
              >
                {saving ? "Saving..." : "Register Asset"}
              </Button>
            </div>
          </div>
        </DialogContent>
      </Dialog>

      {/* Register Agent Dialog */}
      <Dialog open={agentOpen} onOpenChange={setAgentOpen}>
        <DialogContent className="max-w-md">
          <DialogHeader>
            <DialogTitle className="font-heading text-base">
              Register Security Sensor Agent
            </DialogTitle>
            <DialogDescription className="text-xs">
              Enroll a Wazuh, Snort, or custom telemetry collector (`POST
              /api/v1/agents`).
            </DialogDescription>
          </DialogHeader>
          <div className="space-y-3">
            <div className="space-y-1">
              <label className="text-xs font-medium">Agent Name</label>
              <Input
                value={agentName}
                onChange={(e) => setAgentName(e.target.value)}
                placeholder="e.g., wazuh-test-ubuntu"
              />
            </div>
            <div className="grid grid-cols-2 gap-2">
              <div className="space-y-1">
                <label className="text-xs font-medium">Sensor Type</label>
                <select
                  value={agentType}
                  onChange={(e) =>
                    setAgentType(e.target.value as "wazuh" | "snort" | "custom")
                  }
                  className="border-input bg-background h-9 w-full rounded-md border px-2 text-xs"
                >
                  <option value="wazuh">Wazuh</option>
                  <option value="snort">Snort</option>
                  <option value="custom">Custom</option>
                </select>
              </div>
              <div className="space-y-1">
                <label className="text-xs font-medium">External ID</label>
                <Input
                  value={externalAgentId}
                  onChange={(e) => setExternalAgentId(e.target.value)}
                  placeholder="AG-101"
                />
              </div>
            </div>
            <div className="flex justify-end gap-2 pt-2">
              <Button variant="outline" size="sm" onClick={() => setAgentOpen(false)}>
                Cancel
              </Button>
              <Button
                size="sm"
                disabled={saving}
                onClick={() => void handleRegisterAgent()}
              >
                {saving ? "Saving..." : "Register Agent"}
              </Button>
            </div>
          </div>
        </DialogContent>
      </Dialog>
    </div>
  );
}
