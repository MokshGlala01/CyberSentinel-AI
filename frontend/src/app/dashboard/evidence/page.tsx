"use client";

import { CheckCircle2, Copy, FolderLock } from "lucide-react";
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
import { DEMO_EVIDENCE } from "@/data/demo-soc-data";

export default function EvidencePage() {
  const copyHash = (sha256: string) => {
    if (typeof navigator !== "undefined" && navigator.clipboard) {
      void navigator.clipboard.writeText(sha256);
    }
    toast.success("SHA-256 digest copied to clipboard");
  };

  return (
    <div className="space-y-6">
      <div>
        <h2 className="font-heading text-xl font-bold">Digital Evidence Vault</h2>
        <p className="text-muted-foreground text-xs">
          Cryptographic integrity verification and chain-of-custody records (Phase 2 Demo
          UI; Supabase Storage vault activates in Phase 4).
        </p>
      </div>

      <div className="grid gap-4">
        {DEMO_EVIDENCE.map((item) => (
          <Card key={item.id} className="glass-panel">
            <CardHeader className="flex flex-col justify-between gap-3 sm:flex-row sm:items-center">
              <div className="flex items-start gap-3">
                <div className="border-primary/30 bg-primary/10 text-primary flex size-10 items-center justify-center rounded-lg border">
                  <FolderLock className="size-5" />
                </div>
                <div>
                  <div className="flex flex-wrap items-center gap-2">
                    <CardTitle className="font-mono text-sm">{item.name}</CardTitle>
                    <Badge variant="secondary">{item.type}</Badge>
                    <Badge variant="success" className="gap-1">
                      <CheckCircle2 className="size-3" />
                      SHA-256 Verified
                    </Badge>
                  </div>
                  <CardDescription className="mt-1 font-mono text-xs">
                    {item.id} · Case {item.incidentId} · Size: {item.size} · Collected by{" "}
                    {item.collectedBy} ({item.collectedAt})
                  </CardDescription>
                </div>
              </div>
              <Button size="xs" variant="outline" onClick={() => copyHash(item.sha256)}>
                <Copy className="size-3.5" />
                Copy SHA-256
              </Button>
            </CardHeader>
            <CardContent>
              <div className="border-border bg-background/70 text-muted-foreground truncate rounded-md border px-3 py-2 font-mono text-xs">
                sha256: {item.sha256}
              </div>
            </CardContent>
          </Card>
        ))}
      </div>
    </div>
  );
}
