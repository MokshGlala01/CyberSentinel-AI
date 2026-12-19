"use client";

import Link from "next/link";
import { useCallback, useEffect, useRef, useState } from "react";
import {
  ArrowRight,
  Bell,
  Download,
  FlaskConical,
  Play,
  RefreshCw,
  ShieldCheck,
  Workflow,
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
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import {
  DEMO_AUTOMATION_EXECUTIONS,
  DEMO_AUTOMATION_WORKFLOWS,
  DEMO_N8N_TEMPLATES,
} from "@/data/phase10-demo-data";
import { PHASE5_DEMO_PLAYBOOKS } from "@/data/phase5-demo-data";
import {
  fetchAutomationChannelStatusApi,
  fetchAutomationExecutionsApi,
  fetchAutomationWorkflowsApi,
  fetchPlaybooksApi,
  fetchWorkflowTemplatesApi,
  toggleAutomationWorkflowApi,
  triggerAutomationWorkflowApi,
  type AutomationChannelStatusRecord,
  type AutomationExecutionRecord,
  type AutomationWorkflowRecord,
  type ResponsePlaybookRecord,
  type WorkflowTemplateRecord,
} from "@/lib/api";

export default function AutomationPage() {
  const { accessToken, activeOrgId, activeRole, isDemoMode } = useAuth();
  const [playbooks, setPlaybooks] =
    useState<ResponsePlaybookRecord[]>(PHASE5_DEMO_PLAYBOOKS);
  const [workflows, setWorkflows] = useState<AutomationWorkflowRecord[]>(
    DEMO_AUTOMATION_WORKFLOWS
  );
  const [templates, setTemplates] =
    useState<WorkflowTemplateRecord[]>(DEMO_N8N_TEMPLATES);
  const [executions, setExecutions] = useState<AutomationExecutionRecord[]>(
    DEMO_AUTOMATION_EXECUTIONS
  );
  const [channels, setChannels] = useState<AutomationChannelStatusRecord>({
    n8n_webhook_configured: false,
    webhook_secret_configured: false,
    smtp_configured: false,
    whatsapp_configured: false,
    in_app_enabled: true,
  });
  const [busyId, setBusyId] = useState<string | null>(null);
  const demoSeqRef = useRef(1);

  const liveMode = !isDemoMode && Boolean(accessToken && activeOrgId);
  const isAdmin = !liveMode || activeRole === "administrator";
  const canTrigger =
    !liveMode || activeRole === "administrator" || activeRole === "soc_analyst";

  const loadAll = useCallback(async () => {
    if (!liveMode || !accessToken || !activeOrgId) {
      setWorkflows(DEMO_AUTOMATION_WORKFLOWS);
      setTemplates(DEMO_N8N_TEMPLATES);
      setExecutions(DEMO_AUTOMATION_EXECUTIONS);
      return;
    }
    const [pbRes, wfRes, tplRes, execRes, chRes] = await Promise.all([
      fetchPlaybooksApi(accessToken, activeOrgId),
      fetchAutomationWorkflowsApi(accessToken, activeOrgId),
      fetchWorkflowTemplatesApi(accessToken, activeOrgId),
      fetchAutomationExecutionsApi(accessToken, activeOrgId),
      fetchAutomationChannelStatusApi(accessToken, activeOrgId),
    ]);
    if (pbRes.ok && pbRes.data?.length) setPlaybooks(pbRes.data);
    if (wfRes.ok && wfRes.data) setWorkflows(wfRes.data);
    if (tplRes.ok && tplRes.data) setTemplates(tplRes.data);
    if (execRes.ok && execRes.data) setExecutions(execRes.data);
    if (chRes.ok && chRes.data) setChannels(chRes.data);
  }, [accessToken, activeOrgId, liveMode]);

  useEffect(() => {
    const id = requestAnimationFrame(() => {
      void loadAll();
    });
    return () => cancelAnimationFrame(id);
  }, [loadAll]);

  const handleToggle = async (wf: AutomationWorkflowRecord) => {
    if (!liveMode || !accessToken || !activeOrgId) {
      setWorkflows((prev) =>
        prev.map((item) =>
          item.id === wf.id ? { ...item, is_enabled: !item.is_enabled } : item
        )
      );
      toast.success(`${wf.name} ${wf.is_enabled ? "disabled" : "enabled"} (Demo Mode).`);
      return;
    }
    const res = await toggleAutomationWorkflowApi(
      accessToken,
      wf.id,
      !wf.is_enabled,
      activeOrgId
    );
    if (!res.ok) {
      toast.error(res.error ?? "Failed to update workflow status");
      return;
    }
    toast.success(`Updated '${wf.name}' status.`);
    await loadAll();
  };

  const handleTrigger = async (wf: AutomationWorkflowRecord) => {
    setBusyId(wf.id);
    if (!liveMode || !accessToken || !activeOrgId) {
      const nowIso = new Date().toISOString();
      const seq = demoSeqRef.current++;
      const execRow: AutomationExecutionRecord = {
        id: `demo-exec-${seq}`,
        organization_id: "demo-org",
        workflow_id: wf.id,
        workflow_name: wf.name,
        event_type: wf.trigger_event,
        idempotency_key: `demo-${wf.trigger_event}-${seq}`,
        channel: "in_app",
        status: "delivered",
        signature_verified: true,
        retry_count: 0,
        http_status: 200,
        payload_summary: { title: `Dry Run: ${wf.name}`, severity: "high" },
        error_message: null,
        is_synthetic: true,
        delivered_at: nowIso,
        created_at: nowIso,
      };
      setExecutions((prev) => [execRow, ...prev]);
      setWorkflows((prev) =>
        prev.map((item) => (item.id === wf.id ? { ...item, last_run_at: nowIso } : item))
      );
      setBusyId(null);
      toast.success(`Simulated webhook execution for '${wf.name}' (Demo Mode).`);
      return;
    }

    const res = await triggerAutomationWorkflowApi(
      accessToken,
      {
        event_type: wf.trigger_event as
          | "critical_alert"
          | "high_risk_incident"
          | "daily_summary"
          | "weekly_report"
          | "evidence_mismatch"
          | "whatsapp_alert",
        title: `Test Dispatch: ${wf.name}`,
        summary: `Manual workflow verification triggered from CyberSentinel Automation Console.`,
        severity: "high",
        channels: ["in_app", "n8n_webhook"],
        dataset_mode: "live",
      },
      activeOrgId
    );
    setBusyId(null);
    if (!res.ok) {
      toast.error(res.error ?? "Workflow dispatch failed");
      return;
    }
    toast.success(`Dispatched '${wf.name}' (${res.data?.length ?? 0} channel logs).`);
    await loadAll();
  };

  const handleDownloadTemplate = (wfName: string) => {
    const match = templates.find((t) => t.name === wfName);
    if (!match) {
      toast.error("Template JSON not found.");
      return;
    }
    const blob = new Blob([JSON.stringify(match.workflow_json, null, 2)], {
      type: "application/json",
    });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = match.filename;
    link.click();
    URL.revokeObjectURL(url);
    toast.success(`Downloaded '${match.filename}'.`);
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="font-heading text-xl font-bold">
            n8n Automation &amp; Defensive Playbooks
          </h2>
          <p className="text-muted-foreground text-xs">
            HMAC-SHA256 authenticated n8n webhooks, idempotent notification delivery
            (in-app, SMTP, optional WhatsApp), and approval-gated playbooks.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          {!liveMode && (
            <Badge variant="warning" className="gap-1 font-mono text-[10px]">
              <FlaskConical className="size-3" />
              DEMO AUTOMATION
            </Badge>
          )}
          <Button size="xs" variant="outline" onClick={() => void loadAll()}>
            <RefreshCw className="size-3" />
            Refresh
          </Button>
          <Button asChild size="xs">
            <Link href="/dashboard/incidents">
              Open Incidents
              <ArrowRight className="size-3" />
            </Link>
          </Button>
        </div>
      </div>

      {/* Channel Readiness Strip */}
      <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
        {[
          { label: "In-App Notifications", ready: channels.in_app_enabled },
          { label: "n8n Webhook", ready: channels.n8n_webhook_configured },
          { label: "SMTP Email", ready: channels.smtp_configured },
          { label: "WhatsApp Cloud API", ready: channels.whatsapp_configured },
        ].map((ch) => (
          <Card key={ch.label} className="glass-panel">
            <CardContent className="flex items-center justify-between p-3 text-xs">
              <span className="flex items-center gap-2 font-medium">
                <Bell className="size-3.5 text-[#00D9FF]" />
                {ch.label}
              </span>
              <Badge
                variant={ch.ready ? "success" : "outline"}
                className="font-mono text-[10px]"
              >
                {ch.ready ? "CONFIGURED" : "UNCONFIGURED"}
              </Badge>
            </CardContent>
          </Card>
        ))}
      </div>

      <div className="flex items-start gap-2 rounded-lg border border-cyan-500/30 bg-cyan-500/10 p-3 text-xs text-cyan-200">
        <ShieldCheck className="mt-0.5 size-4 shrink-0 text-[#00D9FF]" />
        <span>
          <strong>Workflow Architecture:</strong> CyberSentinel Backend → HMAC-SHA256
          Webhook → Payload Validation → Condition → Notification → Delivery Log Callback.
          All containment playbooks remain <strong>SIMULATED BY DEFAULT</strong>.
        </span>
      </div>

      {/* 6 Importable n8n Workflow Templates */}
      <div className="space-y-3">
        <h3 className="font-heading text-base font-semibold">
          n8n Notification &amp; Report Workflows ({workflows.length})
        </h3>
        <div className="grid gap-4 md:grid-cols-2 lg:grid-cols-3">
          {workflows.map((wf) => {
            const channelsList = Array.isArray(wf.config?.channels)
              ? (wf.config.channels as string[])
              : ["n8n_webhook"];
            return (
              <Card key={wf.id} className="glass-panel flex flex-col justify-between">
                <CardHeader>
                  <div className="flex items-center justify-between gap-2">
                    <div className="border-primary/30 bg-primary/10 text-primary flex size-9 items-center justify-center rounded-lg border">
                      <Workflow className="size-4" />
                    </div>
                    <Badge
                      variant={wf.is_enabled ? "success" : "secondary"}
                      className="font-mono text-[10px] uppercase"
                    >
                      {wf.is_enabled ? "ENABLED" : "DISABLED"}
                    </Badge>
                  </div>
                  <CardTitle className="mt-2 text-base">{wf.name}</CardTitle>
                  <CardDescription className="font-mono text-[11px]">
                    Trigger: {wf.trigger_event}
                  </CardDescription>
                </CardHeader>
                <CardContent className="space-y-3">
                  <p className="text-muted-foreground text-xs">
                    {String(
                      wf.config?.description ?? "Importable n8n workflow template."
                    )}
                  </p>
                  <div className="flex flex-wrap gap-1">
                    {channelsList.map((c) => (
                      <Badge key={c} variant="outline" className="font-mono text-[9px]">
                        {c}
                      </Badge>
                    ))}
                  </div>
                  <div className="text-muted-foreground font-mono text-[10px]">
                    Last Run:{" "}
                    {wf.last_run_at ? new Date(wf.last_run_at).toLocaleString() : "Never"}
                  </div>
                  <div className="flex flex-wrap gap-1.5 border-t border-white/10 pt-2">
                    {canTrigger && (
                      <Button
                        size="xs"
                        disabled={busyId === wf.id || !wf.is_enabled}
                        onClick={() => void handleTrigger(wf)}
                      >
                        <Play className="size-3" />
                        Test Trigger
                      </Button>
                    )}
                    <Button
                      size="xs"
                      variant="outline"
                      onClick={() => handleDownloadTemplate(wf.name)}
                    >
                      <Download className="size-3" />
                      JSON
                    </Button>
                    {isAdmin && (
                      <Button
                        size="xs"
                        variant="ghost"
                        onClick={() => void handleToggle(wf)}
                      >
                        {wf.is_enabled ? "Disable" : "Enable"}
                      </Button>
                    )}
                  </div>
                </CardContent>
              </Card>
            );
          })}
        </div>
      </div>

      {/* Execution History & Delivery Log */}
      <Card className="glass-panel">
        <CardHeader>
          <CardTitle className="text-base">
            Execution History &amp; Delivery Log ({executions.length})
          </CardTitle>
          <CardDescription className="text-xs">
            Tracks HMAC signature verification, idempotency keys, retries, and channel
            delivery outcomes.
          </CardDescription>
        </CardHeader>
        <CardContent className="overflow-x-auto">
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Workflow / Event</TableHead>
                <TableHead>Channel</TableHead>
                <TableHead>Status</TableHead>
                <TableHead>Signature</TableHead>
                <TableHead>Retries</TableHead>
                <TableHead>Timestamp</TableHead>
                <TableHead>Notes / Error</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {executions.length === 0 ? (
                <TableRow>
                  <TableCell
                    colSpan={7}
                    className="text-muted-foreground py-6 text-center text-xs"
                  >
                    No automation executions recorded yet.
                  </TableCell>
                </TableRow>
              ) : (
                executions.map((ex) => (
                  <TableRow key={ex.id}>
                    <TableCell className="font-mono text-xs">
                      <div className="font-semibold">{ex.workflow_name}</div>
                      <div className="text-muted-foreground text-[10px]">
                        {ex.event_type} · {ex.idempotency_key.slice(0, 18)}
                      </div>
                    </TableCell>
                    <TableCell className="font-mono text-xs uppercase">
                      {ex.channel}
                    </TableCell>
                    <TableCell>
                      <Badge
                        variant={
                          ex.status === "delivered"
                            ? "success"
                            : ex.status === "failed" || ex.status === "rate_limited"
                              ? "destructive"
                              : "warning"
                        }
                        className="font-mono text-[10px] uppercase"
                      >
                        {ex.status}
                      </Badge>
                    </TableCell>
                    <TableCell className="font-mono text-xs">
                      {ex.signature_verified ? "Verified" : "Unverified"}
                    </TableCell>
                    <TableCell className="font-mono text-xs">{ex.retry_count}</TableCell>
                    <TableCell className="font-mono text-[11px]">
                      {new Date(ex.created_at).toLocaleString()}
                    </TableCell>
                    <TableCell className="text-muted-foreground max-w-xs text-xs">
                      {ex.error_message ?? "Delivered cleanly."}
                    </TableCell>
                  </TableRow>
                ))
              )}
            </TableBody>
          </Table>
        </CardContent>
      </Card>

      {/* Active Phase 5 Defensive Playbooks */}
      <div className="space-y-3">
        <h3 className="font-heading text-base font-semibold">
          Incident Response Playbooks ({playbooks.length})
        </h3>
        <div className="grid gap-4 md:grid-cols-2">
          {playbooks.map((pb) => (
            <Card key={pb.id} className="glass-panel">
              <CardHeader>
                <div className="flex items-center justify-between gap-2">
                  <Badge variant="purple" className="font-mono text-[10px]">
                    {pb.category}
                  </Badge>
                  <Badge variant="success" className="font-mono text-[10px]">
                    SIMULATED DEFAULT
                  </Badge>
                </div>
                <CardTitle className="mt-2 text-base">{pb.name}</CardTitle>
                <CardDescription className="text-xs">{pb.description}</CardDescription>
              </CardHeader>
            </Card>
          ))}
        </div>
      </div>
    </div>
  );
}
