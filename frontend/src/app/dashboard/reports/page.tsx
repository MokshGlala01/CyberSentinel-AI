"use client";

import { FileBarChart2, FileDown } from "lucide-react";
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

const REPORT_TEMPLATES = [
  {
    id: "RPT-01",
    title: "Executive SOC Posture Summary",
    framework: "NIST CSF 2.0",
    period: "Last 30 Days (Demo)",
    summary: "Security score 89/100, 128 resolved incidents, 1.4s mean SOAR latency.",
  },
  {
    id: "RPT-02",
    title: "Incident & Forensic Chain of Custody",
    framework: "ISO/IEC 27037",
    period: "INC-2026-041",
    summary: "SHA-256 verified memory dump & PCAP artifacts with responder log.",
  },
  {
    id: "RPT-03",
    title: "Vulnerability & DAST Assessment Digest",
    framework: "OWASP ASVS + CVSS v3",
    period: "Weekly Scan (Demo)",
    summary: "Nmap port audit & OWASP ZAP baseline findings across staging assets.",
  },
];

export default function ReportsPage() {
  return (
    <div className="space-y-6">
      <div>
        <h2 className="font-heading text-xl font-bold">Security & Compliance Reports</h2>
        <p className="text-muted-foreground text-xs">
          Generate executive posture summaries and forensic exports (Phase 2 Demo UI).
        </p>
      </div>

      <div className="grid gap-4 md:grid-cols-3">
        {REPORT_TEMPLATES.map((rpt) => (
          <Card key={rpt.id} className="glass-panel flex flex-col justify-between">
            <CardHeader>
              <div className="flex items-center justify-between">
                <FileBarChart2 className="size-5 text-[#00D9FF]" />
                <Badge variant="outline" className="font-mono text-[10px]">
                  {rpt.framework}
                </Badge>
              </div>
              <CardTitle className="mt-3 text-base">{rpt.title}</CardTitle>
              <CardDescription className="font-mono text-xs">
                {rpt.period}
              </CardDescription>
            </CardHeader>
            <CardContent className="space-y-4">
              <p className="text-muted-foreground text-xs">{rpt.summary}</p>
              <Button
                size="sm"
                variant="outline"
                className="w-full"
                onClick={() =>
                  toast.info(`Report ${rpt.id} preview generated (Demo)`, {
                    description: "PDF/CSV backend export connects in Phase 4.",
                  })
                }
              >
                <FileDown className="size-4" />
                Generate Preview (Demo)
              </Button>
            </CardContent>
          </Card>
        ))}
      </div>
    </div>
  );
}
