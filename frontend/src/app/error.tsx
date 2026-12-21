"use client";

import Link from "next/link";
import { AlertTriangle, RotateCcw } from "lucide-react";

import { Button } from "@/components/ui/button";

export default function GlobalError({
  error,
  reset,
}: {
  error: Error & { digest?: string };
  reset: () => void;
}) {
  return (
    <div className="bg-background text-foreground flex min-h-screen items-center justify-center p-6">
      <div className="glass-panel max-w-md space-y-4 rounded-xl border border-red-500/30 p-6 text-center">
        <div className="mx-auto flex size-12 items-center justify-center rounded-full bg-red-500/10 text-red-400">
          <AlertTriangle className="size-6" />
        </div>
        <h2 className="font-heading text-lg font-bold">Unexpected Application Error</h2>
        <p className="text-muted-foreground text-xs">
          {error.message || "Something went wrong while rendering this page."}
        </p>
        <div className="flex justify-center gap-2">
          <Button size="sm" onClick={reset}>
            <RotateCcw className="size-3.5" />
            Try Again
          </Button>
          <Button asChild size="sm" variant="outline">
            <Link href="/dashboard">Return to Dashboard</Link>
          </Button>
        </div>
      </div>
    </div>
  );
}
