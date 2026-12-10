"use client";

import { useState } from "react";
import { CheckCircle2, ShieldAlert, XCircle } from "lucide-react";
import { toast } from "sonner";

import { SeverityBadge } from "@/components/dashboard/severity-badge";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { RECENT_SECURITY_EVENTS } from "@/data/demo-soc-data";

export default function AlertsPage() {
  const [statuses, setStatuses] = useState<Record<string, string>>({});

  const updateAlertStatus = (id: string, nextStatus: string) => {
    setStatuses((prev) => ({ ...prev, [id]: nextStatus }));
    toast.success(`Alert ${id} marked as ${nextStatus} (Demo)`);
  };

  return (
    <div className="space-y-6">
      <div>
        <h2 className="font-heading text-xl font-bold">Alerts Triage Queue</h2>
        <p className="text-muted-foreground text-xs">
          Prioritized high-signal detections ready for analyst acknowledgment or
          escalation (Phase 2 Demo Mode).
        </p>
      </div>

      <div className="grid gap-4">
        {RECENT_SECURITY_EVENTS.map((alert) => {
          const currentStatus = statuses[alert.id] ?? "new";
          return (
            <Card key={alert.id} className="glass-panel">
              <CardHeader className="flex flex-col justify-between gap-3 sm:flex-row sm:items-center">
                <div className="space-y-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="text-primary font-mono text-xs">{alert.id}</span>
                    <SeverityBadge severity={alert.severity} />
                    <Badge variant="outline" className="font-mono text-[10px] uppercase">
                      {currentStatus}
                    </Badge>
                    <Badge variant="purple" className="font-mono text-[10px]">
                      {alert.mitreId}
                    </Badge>
                  </div>
                  <CardTitle className="text-base">{alert.eventType}</CardTitle>
                  <CardDescription className="font-mono text-xs">
                    {alert.source} · Host: {alert.host} · Src IP: {alert.srcIp} ·{" "}
                    {alert.timestamp}
                  </CardDescription>
                </div>

                <div className="flex flex-wrap gap-2">
                  <Button
                    size="xs"
                    variant="outline"
                    onClick={() => updateAlertStatus(alert.id, "acknowledged")}
                  >
                    <CheckCircle2 className="size-3.5 text-emerald-500" />
                    Acknowledge
                  </Button>
                  <Button
                    size="xs"
                    onClick={() => updateAlertStatus(alert.id, "escalated")}
                  >
                    <ShieldAlert className="size-3.5" />
                    Escalate
                  </Button>
                  <Button
                    size="xs"
                    variant="ghost"
                    onClick={() => updateAlertStatus(alert.id, "false_positive")}
                  >
                    <XCircle className="size-3.5" />
                    False Positive
                  </Button>
                </div>
              </CardHeader>
            </Card>
          );
        })}
      </div>
    </div>
  );
}
