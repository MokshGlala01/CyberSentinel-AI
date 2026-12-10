import { FlaskConical } from "lucide-react";

import { Badge } from "@/components/ui/badge";

interface DemoModeBannerProps {
  context?: string;
}

export function DemoModeBanner({
  context = "All security telemetry, threat alerts, incident counts, and scan outputs shown below are synthetic demonstration data for Phase 2 UI verification.",
}: DemoModeBannerProps) {
  return (
    <div
      role="status"
      className="flex flex-col gap-2 rounded-xl border border-amber-500/35 bg-amber-500/10 px-4 py-3 text-xs sm:flex-row sm:items-center sm:justify-between"
    >
      <div className="flex items-start gap-2.5 sm:items-center">
        <FlaskConical className="mt-0.5 size-4 shrink-0 text-amber-500 sm:mt-0" />
        <p className="text-foreground/90">
          <span className="font-semibold text-amber-500">Demo Mode Active:</span>{" "}
          {context}
        </p>
      </div>
      <Badge variant="warning" className="w-fit font-mono text-[10px] uppercase">
        Synthetic Telemetry · Phase 2
      </Badge>
    </div>
  );
}
