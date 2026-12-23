"use client";

import { useCallback, useEffect, useState } from "react";
import {
  AlertTriangle,
  Database,
  FlaskConical,
  RefreshCw,
  ShieldAlert,
  Trash2,
} from "lucide-react";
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
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import {
  fetchDemoDatasetStatusApi,
  resetFullDemoDatasetApi,
  seedFullDemoDatasetApi,
  type DemoDatasetStatusPayload,
} from "@/lib/api";

const MODULE_LABELS: Array<{ key: string; label: string }> = [
  { key: "security_events", label: "Security Events" },
  { key: "alerts", label: "Security Alerts" },
  { key: "incidents", label: "Incidents" },
  { key: "assets", label: "Endpoints" },
  { key: "agents", label: "Sensor Agents" },
  { key: "forensic_cases", label: "Forensic Cases" },
  { key: "evidence_files", label: "Evidence Records" },
  { key: "threat_indicators", label: "Threat IOCs" },
  { key: "vulnerability_findings", label: "Vulnerabilities" },
  { key: "ml_predictions", label: "ML Predictions" },
  { key: "automation_executions", label: "Automation Runs" },
  { key: "notifications", label: "Notifications" },
  { key: "audit_logs", label: "Demo Audit Logs" },
  { key: "report_records", label: "Sample Reports" },
];

export function DemoDatasetPanel() {
  const { accessToken, activeOrgId, activeRole, isDemoMode } = useAuth();
  const [status, setStatus] = useState<DemoDatasetStatusPayload | null>(null);
  const [loading, setLoading] = useState(false);
  const [seeding, setSeeding] = useState(false);
  const [resetting, setResetting] = useState(false);
  const [confirmOpen, setConfirmOpen] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const isAdmin = activeRole === "administrator";
  const canQueryLive = !isDemoMode && Boolean(accessToken) && Boolean(activeOrgId);

  const loadStatus = useCallback(async () => {
    if (!canQueryLive || !accessToken || !activeOrgId) return;
    setLoading(true);
    setError(null);
    const res = await fetchDemoDatasetStatusApi(accessToken, activeOrgId);
    if (res.ok && res.data) {
      setStatus(res.data);
    } else {
      setError(res.error ?? "Unable to load dataset counts.");
    }
    setLoading(false);
  }, [accessToken, activeOrgId, canQueryLive]);

  useEffect(() => {
    const id = requestAnimationFrame(() => {
      void loadStatus();
    });
    return () => cancelAnimationFrame(id);
  }, [loadStatus]);

  const handleSeed = async () => {
    if (!accessToken || !activeOrgId) return;
    setSeeding(true);
    setError(null);
    const res = await seedFullDemoDatasetApi(accessToken, activeOrgId);
    setSeeding(false);
    if (!res.ok || !res.data) {
      const msg = res.error ?? "Failed to seed synthetic demo dataset.";
      setError(msg);
      toast.error("Demo dataset seeding failed", { description: msg });
      return;
    }
    setStatus(res.data.status);
    const totalInserted = Object.values(res.data.inserted_counts).reduce(
      (sum, n) => sum + n,
      0
    );
    toast.success(
      totalInserted > 0
        ? `Loaded ${totalInserted} isolated synthetic records`
        : "Synthetic demo dataset already loaded (idempotent — zero duplicates added)"
    );
  };

  const handleReset = async () => {
    if (!accessToken || !activeOrgId) return;
    setResetting(true);
    setError(null);
    const res = await resetFullDemoDatasetApi(accessToken, activeOrgId);
    setResetting(false);
    setConfirmOpen(false);
    if (!res.ok || !res.data) {
      const msg = res.error ?? "Failed to reset synthetic demo dataset.";
      setError(msg);
      toast.error("Synthetic dataset reset failed", { description: msg });
      return;
    }
    setStatus(res.data.status);
    const totalRemoved = Object.values(res.data.removed_counts).reduce(
      (sum, n) => sum + n,
      0
    );
    toast.success(`Removed ${totalRemoved} synthetic records`, {
      description: "Live records and immutable audit logs were preserved.",
    });
  };

  if (!canQueryLive) {
    return null;
  }

  return (
    <Card className="glass-panel border-amber-500/30">
      <CardHeader className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
        <div className="space-y-1">
          <CardTitle className="font-heading flex items-center gap-2 text-base">
            <FlaskConical className="size-4 text-amber-500" />
            Synthetic Demonstration Dataset
          </CardTitle>
          <CardDescription className="text-xs">
            Seed an isolated, organization-scoped demonstration dataset (RFC 5737 reserved
            IPs, fictional <code className="font-mono">demo-*</code> hosts,{" "}
            <code className="font-mono">is_synthetic = true</code>). Never mixes with or
            modifies live security records.
          </CardDescription>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <Button
            size="sm"
            variant="outline"
            disabled={loading}
            onClick={() => void loadStatus()}
          >
            <RefreshCw className={`size-3.5 ${loading ? "animate-spin" : ""}`} />
            Refresh
          </Button>
          <Button
            size="sm"
            disabled={!isAdmin || seeding}
            onClick={() => void handleSeed()}
            className={
              isAdmin
                ? "bg-[#00D9FF] font-semibold text-[#070B14] hover:bg-[#00D9FF]/90"
                : undefined
            }
          >
            <Database className="size-3.5" />
            {seeding ? "Loading..." : "Load Demo Dataset"}
          </Button>
          {status?.has_synthetic_data && isAdmin && (
            <Button
              size="sm"
              variant="outline"
              disabled={resetting}
              onClick={() => setConfirmOpen(true)}
              className="border-red-500/40 text-red-400 hover:bg-red-500/10"
            >
              <Trash2 className="size-3.5" />
              Reset Synthetic Data
            </Button>
          )}
        </div>
      </CardHeader>

      <CardContent className="space-y-4">
        {!isAdmin && (
          <div className="flex items-center gap-2 rounded-md border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-xs text-amber-400">
            <ShieldAlert className="size-4 shrink-0" />
            <span>
              Administrator permissions are required to load or reset the synthetic demo
              dataset.
            </span>
          </div>
        )}

        {error && (
          <div
            role="alert"
            className="flex items-start gap-2 rounded-md border border-red-500/40 bg-red-500/10 px-3 py-2 text-xs text-red-400"
          >
            <AlertTriangle className="mt-0.5 size-4 shrink-0" />
            <span>{error}</span>
          </div>
        )}

        {status && (
          <>
            <div className="flex flex-wrap items-center gap-2 text-xs">
              <Badge variant="warning" className="font-mono text-[10px]">
                Synthetic Total: {status.synthetic_total}
              </Badge>
              <Badge variant="success" className="font-mono text-[10px]">
                Live Total: {status.live_total}
              </Badge>
              <span className="text-muted-foreground font-mono text-[11px]">
                RFC 5737 IPs: {status.reserved_ip_ranges.join(", ")}
              </span>
            </div>

            <div className="grid grid-cols-2 gap-2 sm:grid-cols-3 lg:grid-cols-5">
              {MODULE_LABELS.map(({ key, label }) => (
                <div
                  key={key}
                  className="border-border bg-background/50 rounded-lg border px-3 py-2"
                >
                  <p className="text-muted-foreground truncate text-[11px]">{label}</p>
                  <p className="font-mono text-sm font-semibold">
                    {status.synthetic_counts[key] ?? 0}
                    <span className="text-muted-foreground ml-1 text-[10px] font-normal">
                      demo
                    </span>
                  </p>
                </div>
              ))}
            </div>
          </>
        )}
      </CardContent>

      <Dialog open={confirmOpen} onOpenChange={setConfirmOpen}>
        <DialogContent className="max-w-md">
          <DialogHeader>
            <DialogTitle className="font-heading flex items-center gap-2 text-base">
              <AlertTriangle className="size-4 text-red-400" />
              Reset Synthetic Demo Dataset?
            </DialogTitle>
            <DialogDescription className="text-xs">
              This deletes <strong>only</strong> records flagged{" "}
              <code className="font-mono">is_synthetic = true</code> inside your active
              organization. Live security data is untouched. Immutable audit log entries
              are preserved for forensic integrity.
            </DialogDescription>
          </DialogHeader>
          <div className="flex justify-end gap-2 pt-2">
            <Button variant="outline" size="sm" onClick={() => setConfirmOpen(false)}>
              Cancel
            </Button>
            <Button
              size="sm"
              variant="destructive"
              disabled={resetting}
              onClick={() => void handleReset()}
            >
              {resetting ? "Resetting..." : "Confirm Reset"}
            </Button>
          </div>
        </DialogContent>
      </Dialog>
    </Card>
  );
}
