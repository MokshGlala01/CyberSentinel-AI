"use client";

import { useState } from "react";
import { Save, Settings, ShieldCheck, UserCheck } from "lucide-react";
import { toast } from "sonner";

import { useAuth } from "@/components/auth/auth-context";
import { DemoDatasetPanel } from "@/components/dashboard/demo-dataset-panel";
import { ThemeToggle } from "@/components/theme-toggle";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { getApiV1Url, updateBackendProfile } from "@/lib/api";
import { createSupabaseBrowserClient } from "@/lib/supabase/client";

export default function SettingsPage() {
  const {
    user,
    accessToken,
    displayName,
    displayEmail,
    activeOrgId,
    activeRole,
    isDemoMode,
    refreshAuth,
  } = useAuth();
  const [fullName, setFullName] = useState(displayName);
  const [retentionDays, setRetentionDays] = useState("90");
  const [notifyCritical, setNotifyCritical] = useState(true);
  const [savingProfile, setSavingProfile] = useState(false);

  const handleSaveProfile = async () => {
    const trimmed = fullName.trim();
    if (!trimmed) {
      toast.error("Full name cannot be empty");
      return;
    }

    if (isDemoMode || !user) {
      toast.success("Profile updated in Demo Mode preview", {
        description: `Display name set to ${trimmed}`,
      });
      return;
    }

    setSavingProfile(true);
    const supabase = createSupabaseBrowserClient();
    if (supabase) {
      const { error } = await supabase.auth.updateUser({
        data: { full_name: trimmed },
      });
      if (error) {
        setSavingProfile(false);
        toast.error("Supabase profile update failed", { description: error.message });
        return;
      }
    }

    if (accessToken) {
      const backendRes = await updateBackendProfile(accessToken, {
        full_name: trimmed,
      });
      if (!backendRes.ok) {
        setSavingProfile(false);
        toast.warning("Updated Supabase Auth metadata; backend DB offline/unmigrated", {
          description: backendRes.error,
        });
        await refreshAuth();
        return;
      }
    }

    await refreshAuth();
    setSavingProfile(false);
    toast.success("Operator profile updated");
  };

  return (
    <div className="space-y-6">
      <div>
        <h2 className="font-heading text-xl font-bold">Profile &amp; Console Settings</h2>
        <p className="text-muted-foreground text-xs">
          Manage your operator identity, session context, appearance, and API diagnostics.
        </p>
      </div>

      <div className="grid gap-6 md:grid-cols-2">
        <Card className="glass-panel">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <UserCheck className="size-4 text-[#00D9FF]" />
              Operator Profile &amp; Session
            </CardTitle>
            <CardDescription>
              Non-privileged profile details (roles are enforced server-side)
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-4">
            <div className="space-y-1.5">
              <label htmlFor="profile-email" className="text-xs font-medium">
                Email
              </label>
              <Input
                id="profile-email"
                value={displayEmail}
                readOnly
                className="font-mono text-xs"
              />
            </div>

            <div className="space-y-1.5">
              <label htmlFor="profile-name" className="text-xs font-medium">
                Full Name
              </label>
              <Input
                id="profile-name"
                value={fullName}
                onChange={(e) => setFullName(e.target.value)}
              />
            </div>

            <div className="border-border bg-background/60 flex flex-wrap items-center gap-2 rounded-lg border p-3 font-mono text-xs">
              <ShieldCheck className="text-primary size-4" />
              <span>Role: {activeRole ?? (isDemoMode ? "demo" : "unassigned")}</span>
              {activeOrgId && (
                <Badge variant="outline" className="text-[10px]">
                  Org: {activeOrgId.slice(0, 8)}...
                </Badge>
              )}
            </div>

            <Button
              size="sm"
              disabled={savingProfile}
              onClick={() => void handleSaveProfile()}
            >
              <Save className="size-4" />
              {savingProfile ? "Saving..." : "Update Profile"}
            </Button>
          </CardContent>
        </Card>

        <Card className="glass-panel">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <Settings className="size-4 text-[#00D9FF]" />
              Appearance &amp; Backend Target
            </CardTitle>
            <CardDescription>Dark/Light theme and API endpoint settings</CardDescription>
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

            <div className="space-y-1.5">
              <label className="text-xs font-medium">Configured FastAPI v1 URL</label>
              <Input value={getApiV1Url()} readOnly className="font-mono text-xs" />
            </div>

            <div className="space-y-1.5">
              <label htmlFor="retention-days" className="text-xs font-medium">
                Audit Log Retention (Days · Policy Preview)
              </label>
              <Input
                id="retention-days"
                value={retentionDays}
                onChange={(e) => setRetentionDays(e.target.value)}
                className="font-mono text-xs"
              />
            </div>
          </CardContent>
        </Card>
      </div>

      <DemoDatasetPanel />
    </div>
  );
}
