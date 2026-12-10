"use client";

import { useState } from "react";
import { Play, ScanSearch } from "lucide-react";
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
import { Input } from "@/components/ui/input";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { DEMO_SCANS, type ScanJobItem } from "@/data/demo-soc-data";

export default function ScansPage() {
  const [scans, setScans] = useState<ScanJobItem[]>(DEMO_SCANS);
  const [target, setTarget] = useState("10.10.2.0/24");
  const [tool, setTool] = useState<"Nmap" | "OWASP ZAP">("Nmap");

  const queueDemoScan = () => {
    if (!target.trim()) {
      toast.error("Specify an allowlisted subnet or URL");
      return;
    }
    const newJob: ScanJobItem = {
      id: `SCN-${312 + scans.length}`,
      tool,
      target: target.trim(),
      profile: tool === "Nmap" ? "Demo Discovery (-sV)" : "Demo ZAP Baseline",
      status: "queued",
      findings: 0,
      duration: "—",
      startedAt: "Pending (Phase 3)",
    };
    setScans((prev) => [newJob, ...prev]);
    toast.info(`Queued ${tool} demo job for ${target}`, {
      description: "Actual scanner execution connects in Phase 3.",
    });
  };

  return (
    <div className="space-y-6">
      <div>
        <h2 className="font-heading text-xl font-bold">
          Active Scans (Nmap & OWASP ZAP)
        </h2>
        <p className="text-muted-foreground text-xs">
          Schedule network discovery and web DAST jobs (Phase 3 backend scanner runner
          placeholder).
        </p>
      </div>

      <Card className="glass-panel">
        <CardHeader>
          <CardTitle className="flex items-center gap-2 text-base">
            <ScanSearch className="size-4 text-[#00D9FF]" />
            Queue Scan Job (Demo)
          </CardTitle>
          <CardDescription>
            Targets are validated against allowlists in Phase 3 FastAPI workers.
          </CardDescription>
        </CardHeader>
        <CardContent className="flex flex-col gap-3 sm:flex-row">
          <select
            aria-label="Scanner tool"
            value={tool}
            onChange={(e) => setTool(e.target.value as "Nmap" | "OWASP ZAP")}
            className="border-input bg-background h-9 rounded-md border px-3 text-sm"
          >
            <option value="Nmap">Nmap Recon</option>
            <option value="OWASP ZAP">OWASP ZAP DAST</option>
          </select>
          <Input
            value={target}
            onChange={(e) => setTarget(e.target.value)}
            placeholder="10.10.2.0/24 or https://staging.internal"
            className="flex-1 font-mono text-xs"
          />
          <Button onClick={queueDemoScan}>
            <Play className="size-4" />
            Queue Demo Scan
          </Button>
        </CardContent>
      </Card>

      <Card className="glass-panel">
        <CardHeader>
          <CardTitle className="text-base">Scan Job History</CardTitle>
        </CardHeader>
        <CardContent>
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Job ID</TableHead>
                <TableHead>Tool</TableHead>
                <TableHead>Target</TableHead>
                <TableHead>Profile</TableHead>
                <TableHead>Status</TableHead>
                <TableHead>Findings</TableHead>
                <TableHead>Duration</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {scans.map((job) => (
                <TableRow key={job.id}>
                  <TableCell className="text-primary font-mono text-xs">
                    {job.id}
                  </TableCell>
                  <TableCell>
                    <Badge variant="secondary">{job.tool}</Badge>
                  </TableCell>
                  <TableCell className="font-mono text-xs">{job.target}</TableCell>
                  <TableCell className="text-xs">{job.profile}</TableCell>
                  <TableCell>
                    <Badge
                      variant={
                        job.status === "completed"
                          ? "success"
                          : job.status === "scheduled"
                            ? "default"
                            : "warning"
                      }
                      className="uppercase"
                    >
                      {job.status}
                    </Badge>
                  </TableCell>
                  <TableCell className="font-mono text-xs">{job.findings}</TableCell>
                  <TableCell className="text-muted-foreground font-mono text-xs">
                    {job.duration}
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
