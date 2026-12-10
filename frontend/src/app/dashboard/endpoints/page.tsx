"use client";

import { useState } from "react";
import { HardDrive, Lock, Unlock } from "lucide-react";
import { toast } from "sonner";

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

export default function EndpointsPage() {
  const [endpoints, setEndpoints] = useState(MONITORED_ENDPOINTS);

  const toggleIsolation = (id: string) => {
    setEndpoints((prev) =>
      prev.map((ep) => {
        if (ep.id !== id) return ep;
        const nextStatus = ep.status === "isolated" ? "healthy" : "isolated";
        toast.info(
          `${ep.hostname} ${nextStatus === "isolated" ? "isolated" : "restored"} (Demo)`,
          {
            description: "Live Wazuh active-response containment unlocks in Phase 3.",
          }
        );
        return { ...ep, status: nextStatus };
      })
    );
  };

  return (
    <div className="space-y-6">
      <div>
        <h2 className="font-heading text-xl font-bold">Monitored Endpoints</h2>
        <p className="text-muted-foreground text-xs">
          Managed servers, workstations, and edge gateways (Demo Wazuh agent inventory).
        </p>
      </div>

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
    </div>
  );
}
