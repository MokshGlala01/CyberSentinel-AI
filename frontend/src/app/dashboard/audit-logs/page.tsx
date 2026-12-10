import { History } from "lucide-react";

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
import { DEMO_AUDIT_LOGS } from "@/data/demo-soc-data";

export default function AuditLogsPage() {
  return (
    <div className="space-y-6">
      <div>
        <h2 className="font-heading text-xl font-bold">Audit Logs</h2>
        <p className="text-muted-foreground text-xs">
          Immutable operator governance & authorization log (Demo Mode).
        </p>
      </div>

      <Card className="glass-panel">
        <CardHeader>
          <CardTitle className="flex items-center gap-2 text-base">
            <History className="size-4 text-[#00D9FF]" />
            Recent Governance Events
          </CardTitle>
        </CardHeader>
        <CardContent>
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Log ID</TableHead>
                <TableHead>Timestamp</TableHead>
                <TableHead>Actor</TableHead>
                <TableHead>Action</TableHead>
                <TableHead>Resource</TableHead>
                <TableHead>Outcome</TableHead>
                <TableHead>Source IP</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {DEMO_AUDIT_LOGS.map((log) => (
                <TableRow key={log.id}>
                  <TableCell className="text-primary font-mono text-xs">
                    {log.id}
                  </TableCell>
                  <TableCell className="text-muted-foreground font-mono text-xs">
                    {log.timestamp}
                  </TableCell>
                  <TableCell className="font-mono text-xs">{log.actor}</TableCell>
                  <TableCell className="font-mono text-xs font-semibold">
                    {log.action}
                  </TableCell>
                  <TableCell className="font-mono text-xs">{log.resource}</TableCell>
                  <TableCell>
                    <Badge
                      variant={log.outcome === "allowed" ? "success" : "destructive"}
                      className="uppercase"
                    >
                      {log.outcome}
                    </Badge>
                  </TableCell>
                  <TableCell className="text-muted-foreground font-mono text-xs">
                    {log.ip}
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </CardContent>
      </Card>
    </div>
  );
}
