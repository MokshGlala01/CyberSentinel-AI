"use client";

import { FileSearch, Terminal } from "lucide-react";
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

const TIMELINE_STEPS = [
  {
    time: "17:42:10 UTC",
    stage: "Initial Execution",
    detail: "WINWORD.EXE (PID 4128) opened macro-enabled invoice_q4.docm",
  },
  {
    time: "17:44:50 UTC",
    stage: "Child Process Spawn",
    detail: "powershell.exe -NoP -NonI -Exec Bypass -enc SQBFAFgA... (PID 7812)",
  },
  {
    time: "17:45:03 UTC",
    stage: "Wazuh EDR Detection",
    detail: "Rule 92032 triggered + ML score 0.96 -> escalated to INC-2026-041",
  },
  {
    time: "17:46:12 UTC",
    stage: "Containment & Acquisition",
    detail: "fin-ws-019 isolated; volatile memory dump EVD-401 hashed via SHA-256",
  },
];

export default function ForensicsPage() {
  return (
    <div className="space-y-6">
      <div className="flex flex-col justify-between gap-3 sm:flex-row sm:items-center">
        <div>
          <h2 className="font-heading text-xl font-bold">Digital Forensics Workspace</h2>
          <p className="text-muted-foreground text-xs">
            Timeline reconstruction & volatile process lineage for INC-2026-041 (Demo).
          </p>
        </div>
        <Button
          size="sm"
          variant="outline"
          onClick={() =>
            toast.info(
              "Artifact acquisition job queued (Phase 6 Sensor Worker Placeholder)"
            )
          }
        >
          <FileSearch className="size-4" />
          Acquire Memory Snapshot (Demo)
        </Button>
      </div>

      <div className="grid gap-6 lg:grid-cols-12">
        <Card className="glass-panel lg:col-span-7">
          <CardHeader>
            <CardTitle>Forensic Attack Timeline · INC-2026-041</CardTitle>
            <CardDescription>Reconstructed host & EDR telemetry sequence</CardDescription>
          </CardHeader>
          <CardContent className="space-y-4">
            {TIMELINE_STEPS.map((step, idx) => (
              <div
                key={step.time}
                className="border-border bg-background/70 flex gap-3 rounded-lg border p-3.5"
              >
                <span className="font-mono text-xs font-bold text-[#00D9FF]">
                  0{idx + 1}
                </span>
                <div className="space-y-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="text-xs font-semibold">{step.stage}</span>
                    <Badge variant="outline" className="font-mono text-[10px]">
                      {step.time}
                    </Badge>
                  </div>
                  <p className="text-muted-foreground font-mono text-xs">{step.detail}</p>
                </div>
              </div>
            ))}
          </CardContent>
        </Card>

        <Card className="glass-panel lg:col-span-5">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <Terminal className="size-4 text-[#00D9FF]" />
              Process Lineage Tree
            </CardTitle>
            <CardDescription>Suspicious parent-child execution trace</CardDescription>
          </CardHeader>
          <CardContent>
            <pre className="border-border bg-background overflow-x-auto rounded-lg border p-4 font-mono text-xs leading-relaxed text-[#00D9FF]">
              {`explorer.exe (PID 2044)
 └─ WINWORD.EXE (PID 4128) [Signed: Microsoft]
     └─ powershell.exe (PID 7812) [FLAGGED: -enc]
         └─ netconn -> 185.220.101.44:443 [BLOCKED]`}
            </pre>
          </CardContent>
        </Card>
      </div>
    </div>
  );
}
