import { Radar } from "lucide-react";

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
import { DEMO_VULNERABILITIES } from "@/data/demo-soc-data";

export default function VulnerabilitiesPage() {
  return (
    <div className="space-y-6">
      <div>
        <h2 className="font-heading text-xl font-bold">Vulnerability Management</h2>
        <p className="text-muted-foreground text-xs">
          Prioritized CVEs discovered by Wazuh vulnerability detector and OWASP ZAP (Demo
          Mode).
        </p>
      </div>

      <Card className="glass-panel">
        <CardHeader>
          <CardTitle className="flex items-center gap-2 text-base">
            <Radar className="size-4 text-[#00D9FF]" />
            Open & Mitigated CVEs
          </CardTitle>
        </CardHeader>
        <CardContent>
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>CVE ID</TableHead>
                <TableHead>Package / Component</TableHead>
                <TableHead>Affected Asset</TableHead>
                <TableHead>CVSS</TableHead>
                <TableHead>Severity</TableHead>
                <TableHead>Status</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {DEMO_VULNERABILITIES.map((vuln) => (
                <TableRow key={vuln.cve}>
                  <TableCell className="text-primary font-mono text-xs">
                    {vuln.cve}
                  </TableCell>
                  <TableCell className="font-mono text-xs">{vuln.package}</TableCell>
                  <TableCell className="font-mono text-xs">{vuln.asset}</TableCell>
                  <TableCell className="font-mono text-xs font-bold">
                    {vuln.cvss.toFixed(1)}
                  </TableCell>
                  <TableCell>
                    <SeverityBadge severity={vuln.severity} />
                  </TableCell>
                  <TableCell>
                    <Badge
                      variant={
                        vuln.status === "mitigated"
                          ? "success"
                          : vuln.status === "patching"
                            ? "warning"
                            : "destructive"
                      }
                      className="uppercase"
                    >
                      {vuln.status}
                    </Badge>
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
