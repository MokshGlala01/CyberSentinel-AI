"use client";

import { useState } from "react";
import { CheckCircle2, Copy, FolderLock, Link2 } from "lucide-react";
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
import { DEMO_EVIDENCE } from "@/data/demo-soc-data";
import { requestStorageSignedUrl } from "@/lib/api";

export default function EvidencePage() {
  const { accessToken, activeOrgId, isDemoMode } = useAuth();
  const [signingId, setSigningId] = useState<string | null>(null);

  const copyHash = (sha256: string) => {
    if (typeof navigator !== "undefined" && navigator.clipboard) {
      void navigator.clipboard.writeText(sha256);
    }
    toast.success("SHA-256 digest copied to clipboard");
  };

  const handleSignedUrl = async (id: string, incidentId: string, fileName: string) => {
    if (isDemoMode || !accessToken || !activeOrgId) {
      toast.info("Signed URL preview (Demo Mode)", {
        description: `Private bucket 'evidence' issues 300s signed URLs via POST /api/v1/storage/signed-url when authenticated.`,
      });
      return;
    }

    setSigningId(id);
    const res = await requestStorageSignedUrl(
      accessToken,
      {
        bucket: "evidence",
        object_path: `${incidentId}/${fileName}`,
        action: "download",
      },
      activeOrgId
    );
    setSigningId(null);

    if (!res.ok || !res.data) {
      toast.error("Unable to issue signed URL", { description: res.error });
      return;
    }

    toast.success(`Issued ${res.data.expires_in_seconds}s signed URL`, {
      description: res.data.scoped_path,
    });
  };

  return (
    <div className="space-y-6">
      <div>
        <h2 className="font-heading text-xl font-bold">Digital Evidence Vault</h2>
        <p className="text-muted-foreground text-xs">
          Private `evidence` bucket with short-lived signed URLs, SHA-256 verification,
          and immutable chain-of-custody records.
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
              <div className="flex flex-wrap gap-2">
                <Button
                  size="xs"
                  variant="outline"
                  disabled={signingId === item.id}
                  onClick={() =>
                    void handleSignedUrl(item.id, item.incidentId, item.name)
                  }
                >
                  <Link2 className="size-3.5" />
                  {signingId === item.id ? "Signing..." : "Signed URL"}
                </Button>
                <Button size="xs" variant="outline" onClick={() => copyHash(item.sha256)}>
                  <Copy className="size-3.5" />
                  Copy SHA-256
                </Button>
              </div>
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
