"use client";

import { Play, Workflow } from "lucide-react";
import { toast } from "sonner";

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

export default function AutomationPage() {
  return (
    <div className="space-y-6">
      <div>
        <h2 className="font-heading text-xl font-bold">SOAR Automation (n8n)</h2>
        <p className="text-muted-foreground text-xs">
          Automated incident response playbooks (Phase 2 Demo UI; live n8n webhook
          execution connects in Phase 4).
        </p>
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
  );
}
