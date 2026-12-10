"use client";

import { useState } from "react";
import { ShieldAlert } from "lucide-react";
import { toast } from "sonner";

import { SeverityBadge } from "@/components/dashboard/severity-badge";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { DEMO_INCIDENTS, type IncidentItem } from "@/data/demo-soc-data";

export default function IncidentsPage() {
  const [incidents, setIncidents] = useState<IncidentItem[]>(DEMO_INCIDENTS);

  const advanceStatus = (id: string) => {
    const order: IncidentItem["status"][] = [
      "open",
      "investigating",
      "contained",
      "resolved",
    ];
    setIncidents((prev) =>
      prev.map((inc) => {
        if (inc.id !== id) return inc;
        const next = order[(order.indexOf(inc.status) + 1) % order.length];
        toast.success(`${inc.id} transitioned to "${next}" (Demo)`);
        return { ...inc, status: next, updatedAt: "Just now" };
      })
    );
  };

  return (
    <div className="space-y-6">
      <div>
        <h2 className="font-heading text-xl font-bold">Incident Response Cases</h2>
        <p className="text-muted-foreground text-xs">
          Case workflow tracking, SLA timers, and responder ownership (Demo Mode).
        </p>
      </div>

      <Card className="glass-panel">
        <CardHeader>
          <CardTitle className="flex items-center gap-2 text-base">
            <ShieldAlert className="size-4 text-[#00D9FF]" />
            Active & Resolved Cases ({incidents.length})
          </CardTitle>
        </CardHeader>
        <CardContent>
          <div className="overflow-x-auto">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Case ID</TableHead>
                  <TableHead>Title</TableHead>
                  <TableHead>Severity</TableHead>
                  <TableHead>Status</TableHead>
                  <TableHead>Assignee</TableHead>
                  <TableHead>SLA</TableHead>
                  <TableHead className="text-right">Workflow</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {incidents.map((inc) => (
                  <TableRow key={inc.id}>
                    <TableCell className="text-primary font-mono text-xs">
                      {inc.id}
                    </TableCell>
                    <TableCell className="max-w-sm min-w-[240px] pr-4 text-xs font-medium whitespace-normal">
                      {inc.title}
                    </TableCell>
                    <TableCell>
                      <SeverityBadge severity={inc.severity} />
                    </TableCell>
                    <TableCell>
                      <Badge
                        variant={
                          inc.status === "resolved"
                            ? "success"
                            : inc.status === "contained"
                              ? "default"
                              : inc.status === "investigating"
                                ? "warning"
                                : "destructive"
                        }
                        className="uppercase"
                      >
                        {inc.status}
                      </Badge>
                    </TableCell>
                    <TableCell className="text-xs">{inc.assignee}</TableCell>
                    <TableCell className="text-muted-foreground font-mono text-xs">
                      {inc.slaRemaining}
                    </TableCell>
                    <TableCell className="text-right">
                      <Button
                        size="xs"
                        variant="outline"
                        onClick={() => advanceStatus(inc.id)}
                      >
                        Advance Stage
                      </Button>
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </div>
        </CardContent>
      </Card>
    </div>
  );
}
