import { Globe } from "lucide-react";

import { SeverityBadge } from "@/components/dashboard/severity-badge";
import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { DEMO_IOCS, MITRE_TECHNIQUES } from "@/data/demo-soc-data";

export default function IntelligencePage() {
  return (
    <div className="space-y-6">
      <div>
        <h2 className="font-heading text-xl font-bold">Threat Intelligence & MITRE</h2>
        <p className="text-muted-foreground text-xs">
          Indicators of Compromise (IOCs) and ATT&CK technique telemetry (Demo Mode).
        </p>
      </div>

      <Card className="glass-panel">
        <CardHeader>
          <CardTitle className="flex items-center gap-2 text-base">
            <Globe className="size-4 text-[#00D9FF]" />
            Active Threat Indicators (IOCs)
          </CardTitle>
        </CardHeader>
        <CardContent>
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Indicator</TableHead>
                <TableHead>Type</TableHead>
                <TableHead>Malware / Threat</TableHead>
                <TableHead>Confidence</TableHead>
                <TableHead>Feed Source</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {DEMO_IOCS.map((ioc) => (
                <TableRow key={ioc.id}>
                  <TableCell className="text-primary font-mono text-xs">
                    {ioc.indicator}
                  </TableCell>
                  <TableCell>
                    <Badge variant="outline">{ioc.type}</Badge>
                  </TableCell>
                  <TableCell className="text-xs">{ioc.malwareFamily}</TableCell>
                  <TableCell className="font-mono text-xs">{ioc.confidence}%</TableCell>
                  <TableCell className="text-muted-foreground text-xs">
                    {ioc.source}
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </CardContent>
      </Card>

      <Card className="glass-panel">
        <CardHeader>
          <CardTitle className="text-base">MITRE ATT&CK Coverage Matrix</CardTitle>
        </CardHeader>
        <CardContent className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
          {MITRE_TECHNIQUES.map((t) => (
            <div
              key={t.id}
              className="border-border bg-background/70 rounded-lg border p-4"
            >
              <div className="flex items-center justify-between">
                <span className="text-primary font-mono text-xs font-bold">{t.id}</span>
                <SeverityBadge severity={t.severity} />
              </div>
              <p className="mt-2 text-sm font-medium">{t.technique}</p>
              <p className="text-muted-foreground text-xs">Tactic: {t.tactic}</p>
            </div>
          ))}
        </CardContent>
      </Card>
    </div>
  );
}
