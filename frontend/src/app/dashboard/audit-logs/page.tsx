"use client";

import { useCallback, useEffect, useMemo, useState } from "react";
import { FlaskConical, History, RefreshCw, Search, ShieldAlert } from "lucide-react";

import { useAuth } from "@/components/auth/auth-context";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { DEMO_AUDIT_LOGS } from "@/data/demo-soc-data";
import { fetchAuditLogsApi, type IncidentAuditLogRecord } from "@/lib/api";

interface DisplayAuditRow {
  id: string;
  timestamp: string;
  actor: string;
  action: string;
  resource: string;
  outcome: string;
  detail: string;
}

export default function AuditLogsPage() {
  const { accessToken, activeOrgId, activeRole, isDemoMode } = useAuth();
  const [liveLogs, setLiveLogs] = useState<IncidentAuditLogRecord[] | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const [query, setQuery] = useState("");
  const [outcomeFilter, setOutcomeFilter] = useState("all");

  const isPrivileged =
    isDemoMode || activeRole === "administrator" || activeRole === "soc_analyst";

  const loadLogs = useCallback(async () => {
    if (isDemoMode || !accessToken) {
      setLiveLogs(null);
      setErrorMsg(null);
      return;
    }
    setLoading(true);
    const res = await fetchAuditLogsApi(accessToken, activeOrgId);
    setLoading(false);
    if (!res.ok || !res.data) {
      setErrorMsg(res.error ?? "Unable to load organization audit logs");
      setLiveLogs(null);
      return;
    }
    setErrorMsg(null);
    setLiveLogs(res.data);
  }, [accessToken, activeOrgId, isDemoMode]);

  useEffect(() => {
    const id = requestAnimationFrame(() => {
      void loadLogs();
    });
    return () => cancelAnimationFrame(id);
  }, [loadLogs]);

  const rows: DisplayAuditRow[] = useMemo(() => {
    if (liveLogs !== null) {
      return liveLogs.map((log) => ({
        id: log.id.slice(0, 8),
        timestamp: new Date(log.created_at).toLocaleString(),
        actor: log.actor_id ? log.actor_id.slice(0, 8) : "system",
        action: log.action,
        resource: `${log.resource_type}${log.resource_id ? `:${log.resource_id.slice(0, 8)}` : ""}`,
        outcome: log.outcome,
        detail: JSON.stringify(log.metadata),
      }));
    }
    return DEMO_AUDIT_LOGS.map((d) => ({
      id: d.id,
      timestamp: d.timestamp,
      actor: d.actor,
      action: d.action,
      resource: d.resource,
      outcome: d.outcome,
      detail: `Source IP: ${d.ip}`,
    }));
  }, [liveLogs]);

  const filtered = useMemo(() => {
    return rows.filter((r) => {
      if (outcomeFilter !== "all" && r.outcome !== outcomeFilter) return false;
      if (query.trim()) {
        const needle = query.trim().toLowerCase();
        return (
          r.action.toLowerCase().includes(needle) ||
          r.resource.toLowerCase().includes(needle) ||
          r.actor.toLowerCase().includes(needle) ||
          r.detail.toLowerCase().includes(needle)
        );
      }
      return true;
    });
  }, [outcomeFilter, query, rows]);

  return (
    <div className="space-y-6">
      <div className="flex flex-col justify-between gap-3 sm:flex-row sm:items-center">
        <div>
          <h2 className="font-heading text-xl font-bold">Audit Logs</h2>
          <p className="text-muted-foreground text-xs">
            {liveLogs !== null
              ? "Database-backed immutable operator & API audit trail (`audit_logs`)."
              : "Immutable operator governance & authorization log (Demo Mode)."}
          </p>
        </div>

        {!isDemoMode && accessToken && (
          <Button
            size="sm"
            variant="outline"
            disabled={loading}
            onClick={() => void loadLogs()}
          >
            <RefreshCw className={`size-3.5 ${loading ? "animate-spin" : ""}`} />
            Refresh
          </Button>
        )}
      </div>

      {(isDemoMode || !accessToken) && (
        <div className="flex items-center gap-2 rounded-lg border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-xs text-amber-500">
          <FlaskConical className="size-4 shrink-0" />
          <span>
            <strong>Demo Mode Active:</strong> Displaying static sample governance audit
            events. Sign in as Administrator or SOC Analyst to view live immutable
            organization `audit_logs`.
          </span>
        </div>
      )}

      {!isDemoMode && accessToken && !isPrivileged && (
        <div className="flex items-center gap-2 rounded-lg border border-red-500/30 bg-red-500/10 px-3 py-2 text-xs text-red-400">
          <ShieldAlert className="size-4 shrink-0" />
          <span>
            Viewer role does not have permission to read organization audit logs (requires
            Administrator or SOC Analyst role).
          </span>
        </div>
      )}

      {errorMsg && isPrivileged && (
        <div className="rounded-lg border border-red-500/30 bg-red-500/10 px-3 py-2 text-xs text-red-400">
          {errorMsg}
        </div>
      )}

      <Card className="glass-panel">
        <CardHeader className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
          <CardTitle className="flex items-center gap-2 text-base">
            <History className="size-4 text-[#00D9FF]" />
            Recent Governance Events ({filtered.length})
          </CardTitle>

          <div className="flex flex-wrap gap-2">
            <div className="relative min-w-[200px]">
              <Search className="text-muted-foreground absolute top-2.5 left-2.5 size-4" />
              <Input
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder="Search action, resource, actor..."
                className="h-9 pl-8 text-xs"
              />
            </div>
            <select
              aria-label="Filter by outcome"
              value={outcomeFilter}
              onChange={(e) => setOutcomeFilter(e.target.value)}
              className="border-input bg-background h-9 rounded-md border px-2.5 text-xs"
            >
              <option value="all">All Outcomes</option>
              <option value="allowed">Allowed</option>
              <option value="denied">Denied</option>
              <option value="blocked">Blocked</option>
            </select>
          </div>
        </CardHeader>
        <CardContent>
          <div className="overflow-x-auto">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Log ID</TableHead>
                  <TableHead>Timestamp</TableHead>
                  <TableHead>Actor</TableHead>
                  <TableHead>Action</TableHead>
                  <TableHead>Resource</TableHead>
                  <TableHead>Outcome</TableHead>
                  <TableHead>Details</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {filtered.length === 0 ? (
                  <TableRow>
                    <TableCell
                      colSpan={7}
                      className="text-muted-foreground py-8 text-center text-xs"
                    >
                      No audit records match the active filter.
                    </TableCell>
                  </TableRow>
                ) : (
                  filtered.map((log) => (
                    <TableRow key={`${log.id}-${log.timestamp}`}>
                      <TableCell className="text-primary font-mono text-xs">
                        {log.id}
                      </TableCell>
                      <TableCell className="text-muted-foreground font-mono text-xs">
                        {log.timestamp}
                      </TableCell>
                      <TableCell className="font-mono text-xs">{log.actor}</TableCell>
                      <TableCell className="font-mono text-xs font-semibold">
                        {log.action}
                      </TableCell>
                      <TableCell className="font-mono text-xs">{log.resource}</TableCell>
                      <TableCell>
                        <Badge
                          variant={log.outcome === "allowed" ? "success" : "destructive"}
                          className="uppercase"
                        >
                          {log.outcome}
                        </Badge>
                      </TableCell>
                      <TableCell className="text-muted-foreground max-w-xs truncate font-mono text-xs">
                        {log.detail}
                      </TableCell>
                    </TableRow>
                  ))
                )}
              </TableBody>
            </Table>
          </div>
        </CardContent>
      </Card>
    </div>
  );
}
