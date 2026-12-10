"use client";

import { FileBarChart2, FileDown } from "lucide-react";
import { toast } from "sonner";

import { useAuth } from "@/components/auth/auth-context";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import { requestStorageSignedUrl } from "@/lib/api";

const REPORT_TEMPLATES = [
  {
    id: "RPT-01",
    fileName: "executive-posture-summary.pdf",
    title: "Executive SOC Posture Summary",
    framework: "NIST CSF 2.0",
    period: "Last 30 Days (Demo)",
    summary: "Security score 89/100, 128 resolved incidents, 1.4s mean SOAR latency.",
  },
  {
    id: "RPT-02",
    fileName: "incident-custody-inc-2026-041.pdf",
    title: "Incident & Forensic Chain of Custody",
    framework: "ISO/IEC 27037",
    period: "INC-2026-041",
    summary: "SHA-256 verified memory dump & PCAP artifacts with responder log.",
  },
  {
    id: "RPT-03",
    fileName: "vulnerability-dast-digest.pdf",
    title: "Vulnerability & DAST Assessment Digest",
    framework: "OWASP ASVS + CVSS v3",
    period: "Weekly Scan (Demo)",
    summary: "Nmap port audit & OWASP ZAP baseline findings across staging assets.",
  },
];

export default function ReportsPage() {
  const { accessToken, activeOrgId, isDemoMode } = useAuth();

  const handleDownloadReport = async (id: string, fileName: string) => {
    if (isDemoMode || !accessToken || !activeOrgId) {
      toast.info(`Report ${id} preview generated (Demo Mode)`, {
        description:
          "Private `reports` bucket issues 300s signed URLs via POST /api/v1/storage/signed-url when authenticated.",
      });
      return;
    }

    const res = await requestStorageSignedUrl(
      accessToken,
      {
        bucket: "reports",
        object_path: fileName,
        action: "download",
      },
      activeOrgId
    );

    if (!res.ok || !res.data) {
      toast.error("Unable to sign report download URL", { description: res.error });
      return;
    }

    toast.success(`Issued ${res.data.expires_in_seconds}s signed report URL`, {
      description: res.data.scoped_path,
    });
  };

  return (
    <div className="space-y-6">
      <div>
        <h2 className="font-heading text-xl font-bold">
          Security &amp; Compliance Reports
        </h2>
        <p className="text-muted-foreground text-xs">
          Generate executive posture summaries and retrieve short-lived signed downloads
          from the private `reports` bucket.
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
                onClick={() => void handleDownloadReport(rpt.id, rpt.fileName)}
              >
                <FileDown className="size-4" />
                Signed Download / Preview
              </Button>
            </CardContent>
          </Card>
        ))}
      </div>
    </div>
  );
}
