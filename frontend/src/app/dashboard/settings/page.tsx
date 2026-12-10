"use client";

import { useState } from "react";
import { Save, Settings } from "lucide-react";
import { toast } from "sonner";

import { ThemeToggle } from "@/components/theme-toggle";
import { Button } from "@/components/ui/button";
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { getApiBaseUrl } from "@/lib/api";

export default function SettingsPage() {
  const [retentionDays, setRetentionDays] = useState("90");
  const [notifyCritical, setNotifyCritical] = useState(true);

  return (
    <div className="space-y-6">
      <div>
        <h2 className="font-heading text-xl font-bold">Console Settings</h2>
        <p className="text-muted-foreground text-xs">
          Appearance, API endpoint diagnostics, and local Demo Mode preferences.
        </p>
      </div>

      <div className="grid gap-6 md:grid-cols-2">
        <Card className="glass-panel">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <Settings className="size-4 text-[#00D9FF]" />
              Appearance & Notifications
            </CardTitle>
            <CardDescription>
              Dark/Light theme and alert dispatch preferences
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-4">
            <div className="border-border bg-background/60 flex items-center justify-between rounded-lg border p-3">
              <div>
                <p className="text-sm font-medium">Theme Mode</p>
                <p className="text-muted-foreground text-xs">
                  Switch between Cyber Dark and Clean Light UI
                </p>
              </div>
              <ThemeToggle />
            </div>

            <label className="border-border bg-background/60 flex items-center justify-between rounded-lg border p-3 text-sm">
              <span>Critical Alert Toast Notifications</span>
              <input
                type="checkbox"
                checked={notifyCritical}
                onChange={(e) => setNotifyCritical(e.target.checked)}
                className="size-4 accent-[#00D9FF]"
              />
            </label>
          </CardContent>
        </Card>

        <Card className="glass-panel">
          <CardHeader>
            <CardTitle className="text-base">Backend & Retention Configuration</CardTitle>
            <CardDescription>
              Runtime environment target and policy preview
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-4">
            <div className="space-y-1.5">
              <label className="text-xs font-medium">Configured FastAPI Base URL</label>
              <Input value={getApiBaseUrl()} readOnly className="font-mono text-xs" />
            </div>

            <div className="space-y-1.5">
              <label htmlFor="retention-days" className="text-xs font-medium">
                Audit Log Retention (Days · Demo Preview)
              </label>
              <Input
                id="retention-days"
                value={retentionDays}
                onChange={(e) => setRetentionDays(e.target.value)}
                className="font-mono text-xs"
              />
            </div>

            <Button
              size="sm"
              onClick={() =>
                toast.success("Preferences saved for current Demo session", {
                  description: `Retention policy preview: ${retentionDays} days`,
                })
              }
            >
              <Save className="size-4" />
              Save Preferences (Demo)
            </Button>
          </CardContent>
        </Card>
      </div>
    </div>
  );
}
