"use client";

import { FlaskConical, ShieldCheck } from "lucide-react";

import { useAuth } from "@/components/auth/auth-context";
import { Badge } from "@/components/ui/badge";

interface DemoModeBannerProps {
  context?: string;
}

export function DemoModeBanner({
  context = "Security metrics and telemetry cards below use synthetic demonstration data while Supabase Auth, RBAC, and DB policies operate live when connected.",
}: DemoModeBannerProps) {
  const { user, activeRole, memberships, activeOrgId, isDemoMode } = useAuth();
  const activeOrg = memberships.find((m) => m.organization_id === activeOrgId);

  if (user && !isDemoMode && activeOrg) {
    return (
      <div
        role="status"
        className="flex flex-col gap-2 rounded-xl border border-emerald-500/30 bg-emerald-500/10 px-4 py-3 text-xs sm:flex-row sm:items-center sm:justify-between"
      >
        <div className="flex items-start gap-2.5 sm:items-center">
          <ShieldCheck className="mt-0.5 size-4 shrink-0 text-emerald-500 sm:mt-0" />
          <p className="text-foreground/90">
            <span className="font-semibold text-emerald-500">Authenticated Session:</span>{" "}
            Organization{" "}
            <span className="font-semibold">{activeOrg.organization_name}</span> · Role{" "}
            <span className="font-mono uppercase">{activeRole ?? "viewer"}</span>. Sample
            dashboard charts retain clearly labeled demo telemetry until Phase 4 sensor
            ingestion.
          </p>
        </div>
        <Badge variant="success" className="w-fit font-mono text-[10px] uppercase">
          Supabase Auth · RLS Active
        </Badge>
      </div>
    );
  }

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
        Synthetic Telemetry · Demo Mode
      </Badge>
    </div>
  );
}
