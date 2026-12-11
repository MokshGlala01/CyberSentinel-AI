"use client";

import Link from "next/link";
import { useCallback, useEffect, useState } from "react";
import { ArrowRight, FlaskConical, Play, ShieldCheck, Workflow } from "lucide-react";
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
import { DEMO_PLAYBOOKS } from "@/data/demo-soc-data";
import { PHASE5_DEMO_PLAYBOOKS } from "@/data/phase5-demo-data";
import { fetchPlaybooksApi, type ResponsePlaybookRecord } from "@/lib/api";

export default function AutomationPage() {
  const { accessToken, activeOrgId, isDemoMode } = useAuth();
  const [playbooks, setPlaybooks] =
    useState<ResponsePlaybookRecord[]>(PHASE5_DEMO_PLAYBOOKS);

  const loadPlaybooks = useCallback(async () => {
    if (isDemoMode || !accessToken || !activeOrgId) return;
    const res = await fetchPlaybooksApi(accessToken, activeOrgId);
    if (res.ok && res.data && res.data.length > 0) {
      setPlaybooks(res.data);
    }
  }, [accessToken, activeOrgId, isDemoMode]);

  useEffect(() => {
    const id = requestAnimationFrame(() => {
      void loadPlaybooks();
    });
    return () => cancelAnimationFrame(id);
  }, [loadPlaybooks]);

  return (
    <div className="space-y-6">
      <div className="flex flex-col justify-between gap-3 sm:flex-row sm:items-center">
        <div>
          <h2 className="font-heading text-xl font-bold">
            Defensive Playbooks &amp; SOAR Automation
          </h2>
          <p className="text-muted-foreground text-xs">
            Phase 5 defensive incident playbooks (simulated containment by default, human
            approval required) paired with upcoming Phase 6 n8n SOAR workflow templates.
          </p>
        </div>

        <Button asChild size="sm">
          <Link href="/dashboard/incidents">
            Open Incidents to Execute
            <ArrowRight className="size-3.5" />
          </Link>
        </Button>
      </div>

      <div className="flex items-start gap-2 rounded-lg border border-cyan-500/30 bg-cyan-500/10 p-3 text-xs text-cyan-200">
        <ShieldCheck className="mt-0.5 size-4 shrink-0 text-[#00D9FF]" />
        <span>
          <strong>Containment Guardrail:</strong> All defensive playbooks run in{" "}
          <span className="font-mono underline">SIMULATED MODE</span> by default.
          Non-simulated action proposals require explicit Administrator approval inside an
          Incident Investigation case.
        </span>
      </div>

      {/* Phase 5 Defensive Playbooks */}
      <div className="space-y-3">
        <h3 className="font-heading text-base font-semibold">
          Active Defensive Response Playbooks ({playbooks.length})
        </h3>
        <div className="grid gap-4 md:grid-cols-2">
          {playbooks.map((pb) => (
            <Card key={pb.id} className="glass-panel flex flex-col justify-between">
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

              <CardContent className="space-y-3">
                <ul className="text-muted-foreground space-y-1.5 text-xs">
                  {pb.steps.map((st) => (
                    <li
                      key={st.step_number}
                      className="bg-background/60 flex items-center justify-between gap-2 rounded px-2.5 py-1.5"
                    >
                      <span>
                        {st.step_number}. {st.title}
                      </span>
                      {st.requires_approval && (
                        <Badge variant="outline" className="font-mono text-[9px]">
                          Approval Gate
                        </Badge>
                      )}
                    </li>
                  ))}
                </ul>

                <div className="border-border flex items-center justify-between border-t pt-3">
                  <span className="text-muted-foreground font-mono text-[11px]">
                    Key: {pb.playbook_key}
                  </span>
                  <Button asChild size="xs" variant="outline">
                    <Link href="/dashboard/incidents">
                      <Play className="size-3" />
                      Run on Incident
                    </Link>
                  </Button>
                </div>
              </CardContent>
            </Card>
          ))}
        </div>
      </div>

      {/* Phase 6 n8n External Webhook Templates */}
      <div className="space-y-3">
        <div className="flex items-center gap-2">
          <h3 className="font-heading text-base font-semibold">
            External n8n SOAR Workflow Templates
          </h3>
          <Badge variant="warning" className="gap-1 font-mono text-[10px]">
            <FlaskConical className="size-3" />
            Phase 6 n8n Webhook Preview
          </Badge>
        </div>
        <div className="grid gap-4 md:grid-cols-3">
          {DEMO_PLAYBOOKS.map((pb) => (
            <Card key={pb.id} className="glass-panel flex flex-col justify-between">
              <CardHeader>
                <div className="flex items-center justify-between">
                  <div className="border-primary/30 bg-primary/10 text-primary flex size-9 items-center justify-center rounded-lg border">
                    <Workflow className="size-4" />
                  </div>
                  <Badge
                    variant={pb.status === "active" ? "success" : "secondary"}
                    className="uppercase"
                  >
                    {pb.status}
                  </Badge>
                </div>
                <CardTitle className="mt-3 text-base">{pb.name}</CardTitle>
                <CardDescription className="font-mono text-xs">
                  Trigger: {pb.trigger}
                </CardDescription>
              </CardHeader>

              <CardContent className="space-y-4">
                <ul className="text-muted-foreground space-y-1.5 text-xs">
                  {pb.actions.map((act) => (
                    <li key={act} className="bg-background/60 rounded px-2.5 py-1.5">
                      • {act}
                    </li>
                  ))}
                </ul>

                <div className="border-border flex items-center justify-between border-t pt-3">
                  <span className="text-muted-foreground font-mono text-[11px]">
                    Runs (24h): {pb.runs24h} · {pb.avgLatency}
                  </span>
                  <Button
                    size="xs"
                    variant="outline"
                    onClick={() =>
                      toast.success(`Simulated dry-run for ${pb.id}`, {
                        description: pb.name,
                      })
                    }
                  >
                    <Play className="size-3" />
                    Dry Run
                  </Button>
                </div>
              </CardContent>
            </Card>
          ))}
        </div>
      </div>
    </div>
  );
}
