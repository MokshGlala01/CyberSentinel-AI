"use client";

import { useState } from "react";
import { Download, Search } from "lucide-react";
import { toast } from "sonner";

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
import { Input } from "@/components/ui/input";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { Tabs, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { RECENT_SECURITY_EVENTS } from "@/data/demo-soc-data";

export default function EventsPage() {
  const [sourceFilter, setSourceFilter] = useState("all");
  const [query, setQuery] = useState("");
  const [selectedId, setSelectedId] = useState(RECENT_SECURITY_EVENTS[0].id);

  const filtered = RECENT_SECURITY_EVENTS.filter((evt) => {
    const matchesSource = sourceFilter === "all" || evt.source === sourceFilter;
    const matchesQuery =
      !query.trim() ||
      evt.eventType.toLowerCase().includes(query.toLowerCase()) ||
      evt.host.toLowerCase().includes(query.toLowerCase()) ||
      evt.mitreId.toLowerCase().includes(query.toLowerCase());
    return matchesSource && matchesQuery;
  });

  const activeEvent =
    RECENT_SECURITY_EVENTS.find((e) => e.id === selectedId) ?? filtered[0];

  return (
    <div className="space-y-6">
      <div className="flex flex-col justify-between gap-3 sm:flex-row sm:items-center">
        <div>
          <h2 className="font-heading text-xl font-bold">Security Events Stream</h2>
          <p className="text-muted-foreground text-xs">
            Normalized Wazuh, Snort, ML Engine, Nmap, and OWASP ZAP demo telemetry.
          </p>
        </div>
        <Button
          variant="outline"
          size="sm"
          onClick={() =>
            toast.info("Demo JSON export simulated", {
              description: "Live log export activates in Phase 3.",
            })
          }
        >
          <Download className="size-4" />
          Export JSON (Demo)
        </Button>
      </div>

      <Card className="glass-panel">
        <CardHeader className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
          <Tabs value={sourceFilter} onValueChange={setSourceFilter}>
            <TabsList className="flex-wrap">
              <TabsTrigger value="all">All</TabsTrigger>
              <TabsTrigger value="Wazuh">Wazuh</TabsTrigger>
              <TabsTrigger value="Snort">Snort</TabsTrigger>
              <TabsTrigger value="ML Engine">ML Engine</TabsTrigger>
              <TabsTrigger value="Nmap">Nmap</TabsTrigger>
              <TabsTrigger value="OWASP ZAP">OWASP ZAP</TabsTrigger>
            </TabsList>
          </Tabs>

          <div className="relative w-full sm:w-64">
            <Search className="text-muted-foreground absolute top-2.5 left-2.5 size-4" />
            <Input
              className="pl-8"
              placeholder="Filter events..."
              value={query}
              onChange={(e) => setQuery(e.target.value)}
            />
          </div>
        </CardHeader>

        <CardContent>
          <div className="overflow-x-auto">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>ID</TableHead>
                  <TableHead>Timestamp</TableHead>
                  <TableHead>Source</TableHead>
                  <TableHead>Host / IP</TableHead>
                  <TableHead>Event</TableHead>
                  <TableHead>ML Score</TableHead>
                  <TableHead>Severity</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {filtered.map((evt) => (
                  <TableRow
                    key={evt.id}
                    onClick={() => setSelectedId(evt.id)}
                    className="cursor-pointer"
                  >
                    <TableCell className="text-primary font-mono text-xs">
                      {evt.id}
                    </TableCell>
                    <TableCell className="text-muted-foreground font-mono text-xs">
                      {evt.timestamp}
                    </TableCell>
                    <TableCell>
                      <Badge variant="secondary">{evt.source}</Badge>
                    </TableCell>
                    <TableCell className="font-mono text-xs">
                      {evt.host} ({evt.srcIp})
                    </TableCell>
                    <TableCell className="max-w-sm truncate text-xs">
                      {evt.eventType}
                    </TableCell>
                    <TableCell className="font-mono text-xs">
                      {evt.anomalyScore.toFixed(2)}
                    </TableCell>
                    <TableCell>
                      <SeverityBadge severity={evt.severity} />
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </div>
        </CardContent>
      </Card>

      {activeEvent && (
        <Card className="glass-panel">
          <CardHeader>
            <CardTitle className="text-sm">
              Raw Log Inspector ·{" "}
              <span className="text-primary font-mono">{activeEvent.id}</span>
            </CardTitle>
            <CardDescription>
              MITRE {activeEvent.mitreId} · Source {activeEvent.source}
            </CardDescription>
          </CardHeader>
          <CardContent>
            <pre className="border-border bg-background text-primary overflow-x-auto rounded-lg border p-4 font-mono text-xs">
              {activeEvent.rawLog}
            </pre>
          </CardContent>
        </Card>
      )}
    </div>
  );
}
