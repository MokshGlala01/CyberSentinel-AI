"use client";

import Link from "next/link";
import {
  AlertTriangle,
  Building2,
  FlaskConical,
  RefreshCw,
  ShieldCheck,
} from "lucide-react";
import { useState } from "react";
import { toast } from "sonner";

import { useAuth } from "@/components/auth/auth-context";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";

interface DemoModeBannerProps {
  context?: string;
}

export function DemoModeBanner({
  context = "Security metrics and telemetry cards below use synthetic demonstration data while Supabase Auth, RBAC, and DB policies operate live when connected.",
}: DemoModeBannerProps) {
  const {
    user,
    activeRole,
    memberships,
    activeOrgId,
    isDemoMode,
    backendStatus,
    backendError,
    refreshAuth,
    switchToDemoMode,
  } = useAuth();
  const [retrying, setRetrying] = useState(false);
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
            <span className="font-mono uppercase">{activeRole ?? "viewer"}</span>. Live
            RBAC and organization isolation are enforced by FastAPI &amp; PostgreSQL RLS.
          </p>
        </div>
        <Badge variant="success" className="w-fit font-mono text-[10px] uppercase">
          Supabase Auth · RLS Active
        </Badge>
      </div>
    );
  }

  if (user && !isDemoMode) {
    const isMissingOrg = backendStatus === "no_organization";
    const statusLabel =
      backendStatus === "checking"
        ? "Verifying..."
        : isMissingOrg
          ? "No Organization"
          : backendStatus === "unreachable"
            ? "API Unreachable / CORS"
            : backendStatus === "database_unavailable"
              ? "Database Unreachable"
              : backendStatus === "unauthorized"
                ? "JWT Rejected"
                : backendStatus === "sync_conflict"
                  ? "User Sync Required"
                  : "RBAC Unverified";

    const headline = isMissingOrg
      ? "Organization Membership Required:"
      : "Supabase Auth Active — Backend Verification Unavailable:";

    const bodyText = isMissingOrg
      ? "Supabase Auth is active and the FastAPI API is connected, but your account does not belong to any organization yet. Live operations remain locked until you accept an invitation or create an isolated workspace."
      : "You are signed in, so live mode is not mixing synthetic demo records. Organization permissions remain locked until FastAPI verifies your membership.";

    return (
      <div
        role="status"
        className="flex flex-col gap-2.5 rounded-xl border border-amber-500/40 bg-amber-500/10 px-4 py-3 text-xs lg:flex-row lg:items-center lg:justify-between"
      >
        <div className="flex items-start gap-2.5">
          {isMissingOrg ? (
            <Building2 className="mt-0.5 size-4 shrink-0 text-amber-500" />
          ) : (
            <AlertTriangle className="mt-0.5 size-4 shrink-0 text-amber-500" />
          )}
          <div className="space-y-0.5">
            <p className="text-foreground/90">
              <span className="font-semibold text-amber-500">{headline}</span> {bodyText}
            </p>
            {backendError && !isMissingOrg && (
              <p className="text-muted-foreground font-mono text-[11px]">
                Detail: {backendError}
              </p>
            )}
          </div>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <Badge variant="warning" className="w-fit font-mono text-[10px] uppercase">
            {statusLabel}
          </Badge>
          {isMissingOrg && (
            <Button
              asChild
              size="xs"
              className="bg-[#00D9FF] font-semibold text-[#070B14] hover:bg-[#00D9FF]/90"
            >
              <Link href="/dashboard/onboarding">
                <Building2 className="size-3" />
                Set Up Organization
              </Link>
            </Button>
          )}
          {typeof refreshAuth === "function" && (
            <Button
              size="xs"
              variant="outline"
              disabled={retrying}
              onClick={async () => {
                setRetrying(true);
                await refreshAuth();
                setRetrying(false);
              }}
            >
              <RefreshCw className={`size-3 ${retrying ? "animate-spin" : ""}`} />
              Retry
            </Button>
          )}
          {typeof switchToDemoMode === "function" && (
            <Button
              size="xs"
              variant="outline"
              onClick={async () => {
                await switchToDemoMode();
                toast.info("Switched to isolated Demo Mode", {
                  description:
                    "Live session signed out. Synthetic records are stored separately.",
                });
              }}
            >
              <FlaskConical className="size-3" />
              Switch to Demo Mode
            </Button>
          )}
        </div>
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
