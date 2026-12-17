"use client";

import { useCallback, useEffect, useState } from "react";
import { FlaskConical, Radar, RefreshCw } from "lucide-react";

import { useAuth } from "@/components/auth/auth-context";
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
import { DEMO_VULNERABILITIES } from "@/data/demo-soc-data";
import { fetchVulnerabilitiesApi, type VulnerabilityFindingRecord } from "@/lib/api";

interface DisplayVulnerability {
  id: string;
  cve: string;
  packageName: string;
  asset: string;
  cvss: number | null;
  severity: "info" | "low" | "medium" | "high" | "critical";
  status: string;
  discoveredBy: string;
}

const DEMO_DISPLAY_VULNS: DisplayVulnerability[] = DEMO_VULNERABILITIES.map((v) => ({
  id: v.cve,
  cve: v.cve,
  packageName: v.package,
  asset: v.asset,
  cvss: v.cvss,
  severity: v.severity,
  status: v.status,
  discoveredBy: "demo_seed",
}));

export default function VulnerabilitiesPage() {
  const { accessToken, activeOrgId, isDemoMode } = useAuth();
  const [items, setItems] = useState<DisplayVulnerability[]>(DEMO_DISPLAY_VULNS);
  const [loading, setLoading] = useState(false);

  const loadVulnerabilities = useCallback(async () => {
    if (isDemoMode || !accessToken || !activeOrgId) {
      setItems(DEMO_DISPLAY_VULNS);
      return;
    }

    setLoading(true);
    const res = await fetchVulnerabilitiesApi(accessToken, activeOrgId);
    setLoading(false);
    if (res.ok && res.data) {
      setItems(
        res.data.map((row: VulnerabilityFindingRecord) => ({
          id: row.id,
          cve: row.cve_id,
          packageName: row.package_name ?? "unknown",
          asset: row.hostname ?? row.asset_id ?? "Unbound Endpoint",
          cvss: row.cvss_score,
          severity: (row.severity as DisplayVulnerability["severity"]) ?? "medium",
          status: row.status,
          discoveredBy: row.discovered_by,
        }))
      );
    }
  }, [accessToken, activeOrgId, isDemoMode]);

  useEffect(() => {
    const id = requestAnimationFrame(() => {
      void loadVulnerabilities();
    });
    return () => cancelAnimationFrame(id);
  }, [loadVulnerabilities]);

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="font-heading text-xl font-bold">Vulnerability Management</h2>
          <p className="text-muted-foreground text-xs">
            Prioritized CVEs synchronized from Wazuh vulnerability-detector and security
            scanners.
          </p>
        </div>
        <div className="flex items-center gap-2">
          {(isDemoMode || !accessToken) && (
            <Badge variant="warning" className="gap-1 font-mono text-[10px]">
              <FlaskConical className="size-3" />
              DEMO MODE
            </Badge>
          )}
          <Button
            size="xs"
            variant="outline"
            disabled={loading}
            onClick={() => void loadVulnerabilities()}
          >
            <RefreshCw className="size-3" />
            Refresh
          </Button>
        </div>
      </div>

      <Card className="glass-panel">
        <CardHeader>
          <CardTitle className="flex items-center gap-2 text-base">
            <Radar className="size-4 text-[#00D9FF]" />
            Open &amp; Mitigated CVEs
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
                <TableHead>Source</TableHead>
                <TableHead>Status</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {items.length === 0 ? (
                <TableRow>
                  <TableCell
                    colSpan={7}
                    className="text-muted-foreground py-6 text-center text-xs"
                  >
                    No vulnerability findings synced yet. Run Wazuh live sync or import
                    sample alerts in Integrations.
                  </TableCell>
                </TableRow>
              ) : (
                items.map((vuln) => (
                  <TableRow key={vuln.id}>
                    <TableCell className="text-primary font-mono text-xs">
                      {vuln.cve}
                    </TableCell>
                    <TableCell className="font-mono text-xs">
                      {vuln.packageName}
                    </TableCell>
                    <TableCell className="font-mono text-xs">{vuln.asset}</TableCell>
                    <TableCell className="font-mono text-xs font-bold">
                      {vuln.cvss != null ? vuln.cvss.toFixed(1) : "—"}
                    </TableCell>
                    <TableCell>
                      <SeverityBadge severity={vuln.severity} />
                    </TableCell>
                    <TableCell className="font-mono text-xs uppercase">
                      {vuln.discoveredBy}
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
                ))
              )}
            </TableBody>
          </Table>
        </CardContent>
      </Card>
    </div>
  );
}
