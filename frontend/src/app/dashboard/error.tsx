"use client";

import { AlertTriangle, RotateCcw } from "lucide-react";

import { Button } from "@/components/ui/button";

export default function DashboardError({
  error,
  reset,
}: {
  error: Error & { digest?: string };
  reset: () => void;
}) {
  return (
    <div className="glass-panel mx-auto my-12 max-w-lg space-y-4 rounded-xl border border-red-500/30 p-6 text-center">
      <div className="mx-auto flex size-11 items-center justify-center rounded-full bg-red-500/10 text-red-400">
        <AlertTriangle className="size-5" />
      </div>
      <h2 className="font-heading text-base font-bold">Unable to Render Module</h2>
      <p className="text-muted-foreground text-xs">
        {error.message ||
          "A runtime error interrupted this SOC module. Your session and data remain safe."}
      </p>
      <Button size="sm" onClick={reset}>
        <RotateCcw className="size-3.5" />
        Retry Module
      </Button>
    </div>
  );
}
