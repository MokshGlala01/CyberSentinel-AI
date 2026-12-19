"use client";

import { useState } from "react";
import { ShieldCheck } from "lucide-react";
import { toast } from "sonner";

import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { createAssetApi, type AssetRecord } from "@/lib/api";

export interface RegisterAssetDialogProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  accessToken: string | null;
  activeOrgId: string | null;
  isDemoMode: boolean;
  onCreated: (asset: AssetRecord) => void | Promise<void>;
  defaultAuthorized?: boolean;
}

export function RegisterAssetDialog({
  open,
  onOpenChange,
  accessToken,
  activeOrgId,
  isDemoMode,
  onCreated,
  defaultAuthorized = true,
}: RegisterAssetDialogProps) {
  const [hostname, setHostname] = useState("");
  const [ipAddress, setIpAddress] = useState("192.168.56.20");
  const [osFamily, setOsFamily] = useState("Ubuntu 24.04 LTS");
  const [assetType, setAssetType] = useState<
    "server" | "workstation" | "firewall" | "container" | "web_app" | "cloud"
  >("server");
  const [criticality, setCriticality] = useState<"low" | "medium" | "high" | "critical">(
    "high"
  );
  const [targetUrl, setTargetUrl] = useState("");
  const [ownershipConfirmed, setOwnershipConfirmed] = useState(defaultAuthorized);
  const [authorizationConfirmed, setAuthorizationConfirmed] = useState(defaultAuthorized);
  const [authorizationNotes, setAuthorizationNotes] = useState("");
  const [saving, setSaving] = useState(false);

  const resetForm = () => {
    setHostname("");
    setIpAddress("192.168.56.20");
    setOsFamily("Ubuntu 24.04 LTS");
    setAssetType("server");
    setCriticality("high");
    setTargetUrl("");
    setOwnershipConfirmed(defaultAuthorized);
    setAuthorizationConfirmed(defaultAuthorized);
    setAuthorizationNotes("");
  };

  const handleSubmit = async () => {
    const cleanHost = hostname.trim();
    const cleanIp = ipAddress.trim();
    if (!cleanHost || !cleanIp) {
      toast.error("Asset name / hostname and IP address are required.");
      return;
    }

    if (authorizationConfirmed && !ownershipConfirmed) {
      toast.error("Confirm asset ownership before marking assessment authorized.");
      return;
    }

    setSaving(true);
    const nowIso = new Date().toISOString();
    const isAuthorized = ownershipConfirmed && authorizationConfirmed;

    if (isDemoMode || !accessToken) {
      const demoAsset: AssetRecord = {
        id: `demo-asset-${Date.now()}`,
        organization_id: activeOrgId ?? "demo-org",
        hostname: cleanHost,
        ip_address: cleanIp,
        os_family: osFamily.trim() || assetType,
        asset_type: assetType,
        criticality,
        status: "active",
        ownership_confirmed: ownershipConfirmed,
        authorization_confirmed: authorizationConfirmed,
        authorized_at: isAuthorized ? nowIso : null,
        target_url: targetUrl.trim() || null,
        authorization_notes: authorizationNotes.trim() || null,
        created_at: nowIso,
      };
      setSaving(false);
      await onCreated(demoAsset);
      onOpenChange(false);
      resetForm();
      toast.success(`Registered '${cleanHost}' in Demo Mode inventory.`);
      return;
    }

    const res = await createAssetApi(
      accessToken,
      {
        hostname: cleanHost,
        ip_address: cleanIp,
        os_family: osFamily.trim() || undefined,
        asset_type: assetType,
        criticality,
        target_url: targetUrl.trim() || undefined,
        ownership_confirmed: ownershipConfirmed,
        authorization_confirmed: authorizationConfirmed,
        authorization_notes: authorizationNotes.trim() || undefined,
      },
      activeOrgId
    );
    setSaving(false);
    if (!res.ok || !res.data) {
      toast.error(res.error ?? "Failed to register asset");
      return;
    }
    await onCreated(res.data);
    onOpenChange(false);
    resetForm();
    toast.success(`Registered authorized lab asset '${res.data.hostname}'.`);
  };

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="max-h-[90vh] max-w-lg overflow-y-auto">
        <DialogHeader>
          <DialogTitle className="font-heading flex items-center gap-2 text-base">
            <ShieldCheck className="size-4 text-[#00D9FF]" />
            Register Authorized Test Asset
          </DialogTitle>
          <DialogDescription className="text-xs">
            Register an isolated lab host (RFC 1918 private IP or loopback) with ownership
            and authorization confirmation. Public internet targets cannot be marked
            authorized.
          </DialogDescription>
        </DialogHeader>

        <div className="space-y-3">
          <div className="space-y-1">
            <label htmlFor="reg-asset-hostname" className="text-xs font-medium">
              Asset Name / Hostname
            </label>
            <Input
              id="reg-asset-hostname"
              value={hostname}
              onChange={(e) => setHostname(e.target.value)}
              placeholder="e.g., lab-ubuntu-01"
            />
          </div>

          <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
            <div className="space-y-1">
              <label htmlFor="reg-asset-ip" className="text-xs font-medium">
                Lab IP Address
              </label>
              <Input
                id="reg-asset-ip"
                value={ipAddress}
                onChange={(e) => setIpAddress(e.target.value)}
                placeholder="192.168.56.20"
              />
            </div>
            <div className="space-y-1">
              <label htmlFor="reg-asset-os" className="text-xs font-medium">
                Operating System
              </label>
              <Input
                id="reg-asset-os"
                value={osFamily}
                onChange={(e) => setOsFamily(e.target.value)}
                placeholder="Ubuntu 24.04 LTS"
              />
            </div>
          </div>

          <div className="grid grid-cols-2 gap-2">
            <div className="space-y-1">
              <label htmlFor="reg-asset-type" className="text-xs font-medium">
                Asset Type
              </label>
              <select
                id="reg-asset-type"
                value={assetType}
                onChange={(e) =>
                  setAssetType(
                    e.target.value as
                      | "server"
                      | "workstation"
                      | "firewall"
                      | "container"
                      | "web_app"
                      | "cloud"
                  )
                }
                className="border-input bg-background h-9 w-full rounded-md border px-2 text-xs"
              >
                <option value="server">Server</option>
                <option value="workstation">Workstation</option>
                <option value="firewall">Firewall</option>
                <option value="container">Container</option>
                <option value="web_app">Web App</option>
                <option value="cloud">Cloud</option>
              </select>
            </div>
            <div className="space-y-1">
              <label htmlFor="reg-asset-criticality" className="text-xs font-medium">
                Criticality
              </label>
              <select
                id="reg-asset-criticality"
                value={criticality}
                onChange={(e) =>
                  setCriticality(e.target.value as "low" | "medium" | "high" | "critical")
                }
                className="border-input bg-background h-9 w-full rounded-md border px-2 text-xs"
              >
                <option value="critical">Critical</option>
                <option value="high">High</option>
                <option value="medium">Medium</option>
                <option value="low">Low</option>
              </select>
            </div>
          </div>

          <div className="space-y-1">
            <label htmlFor="reg-asset-url" className="text-xs font-medium">
              Lab Target URL <span className="text-muted-foreground">(optional)</span>
            </label>
            <Input
              id="reg-asset-url"
              value={targetUrl}
              onChange={(e) => setTargetUrl(e.target.value)}
              placeholder="e.g., https://192.168.56.20:8443"
            />
          </div>

          <div className="space-y-2 rounded-md border border-[#00D9FF]/25 bg-[#00D9FF]/5 p-3">
            <p className="font-mono text-[11px] font-semibold text-[#00D9FF] uppercase">
              Authorization Information
            </p>
            <label className="flex cursor-pointer items-start gap-2 text-xs">
              <input
                type="checkbox"
                checked={ownershipConfirmed}
                onChange={(e) => setOwnershipConfirmed(e.target.checked)}
                className="mt-0.5 size-3.5 rounded accent-[#00D9FF]"
              />
              <span>
                I confirm ownership or management rights for this isolated lab host.
              </span>
            </label>
            <label className="flex cursor-pointer items-start gap-2 text-xs">
              <input
                type="checkbox"
                checked={authorizationConfirmed}
                onChange={(e) => setAuthorizationConfirmed(e.target.checked)}
                className="mt-0.5 size-3.5 rounded accent-[#00D9FF]"
              />
              <span>
                Explicit authorization is granted for passive/approved lab security checks
                and imported scan reports.
              </span>
            </label>
            <div className="space-y-1 pt-1">
              <label htmlFor="reg-asset-auth-notes" className="text-xs font-medium">
                Authorization Notes / Scope
              </label>
              <textarea
                id="reg-asset-auth-notes"
                rows={2}
                value={authorizationNotes}
                onChange={(e) => setAuthorizationNotes(e.target.value)}
                placeholder="Lab owner, approved VirtualBox subnet, ticket/reference, permitted check window..."
                className="border-input bg-background w-full rounded-md border px-2.5 py-1.5 text-xs focus:ring-1 focus:ring-[#00D9FF] focus:outline-none"
              />
            </div>
          </div>

          <div className="flex justify-end gap-2 pt-1">
            <Button variant="outline" size="sm" onClick={() => onOpenChange(false)}>
              Cancel
            </Button>
            <Button size="sm" disabled={saving} onClick={() => void handleSubmit()}>
              {saving ? "Saving..." : "Register Asset"}
            </Button>
          </div>
        </div>
      </DialogContent>
    </Dialog>
  );
}
