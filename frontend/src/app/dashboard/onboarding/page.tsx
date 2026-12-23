"use client";

import Link from "next/link";
import { useRouter } from "next/navigation";
import { useCallback, useEffect, useState } from "react";
import {
  AlertTriangle,
  ArrowRight,
  Building2,
  CheckCircle2,
  FlaskConical,
  KeyRound,
  Mail,
  ShieldCheck,
} from "lucide-react";
import { toast } from "sonner";

import { useAuth } from "@/components/auth/auth-context";
import { DemoDatasetPanel } from "@/components/dashboard/demo-dataset-panel";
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
import {
  acceptInvitationApi,
  createOrganizationApi,
  fetchMyInvitationsApi,
  type OrganizationInvitationRecord,
} from "@/lib/api";

function suggestSlug(name: string): string {
  return name
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 80);
}

export default function OrganizationOnboardingPage() {
  const router = useRouter();
  const {
    accessToken,
    user,
    displayEmail,
    isDemoMode,
    memberships,
    activeOrgId,
    activeRole,
    refreshAuth,
    switchToDemoMode,
  } = useAuth();

  const [pendingInvites, setPendingInvites] = useState<OrganizationInvitationRecord[]>(
    []
  );
  const [invitesError, setInvitesError] = useState<string | null>(null);
  const [loadingInvites, setLoadingInvites] = useState(false);

  const [inviteToken, setInviteToken] = useState("");
  const [accepting, setAccepting] = useState(false);
  const [inviteActionError, setInviteActionError] = useState<string | null>(null);

  const [orgName, setOrgName] = useState("");
  const [orgSlug, setOrgSlug] = useState("");
  const [creatingOrg, setCreatingOrg] = useState(false);
  const [createOrgError, setCreateOrgError] = useState<string | null>(null);

  const activeOrg = memberships.find((m) => m.organization_id === activeOrgId);

  const loadInvites = useCallback(async () => {
    if (!accessToken || isDemoMode) return;
    setLoadingInvites(true);
    setInvitesError(null);
    const res = await fetchMyInvitationsApi(accessToken);
    if (res.ok && res.data) {
      setPendingInvites(res.data);
    } else {
      setInvitesError(res.error ?? "Unable to check pending invitations.");
    }
    setLoadingInvites(false);
  }, [accessToken, isDemoMode]);

  useEffect(() => {
    const id = requestAnimationFrame(() => {
      void loadInvites();
    });
    return () => cancelAnimationFrame(id);
  }, [loadInvites]);

  const handleAcceptInvite = async (payload: {
    token?: string;
    invitation_id?: string;
  }) => {
    if (!accessToken) return;
    setInviteActionError(null);
    setAccepting(true);
    const res = await acceptInvitationApi(accessToken, payload);
    setAccepting(false);

    if (!res.ok || !res.data) {
      const msg = res.error ?? "Invitation could not be accepted.";
      setInviteActionError(msg);
      toast.error(msg);
      return;
    }

    toast.success(`Joined organization as ${res.data.role}`);
    setInviteToken("");
    await refreshAuth();
    router.push("/dashboard/incidents");
  };

  const handleCreateOrg = async () => {
    if (!accessToken) return;
    setCreateOrgError(null);
    const cleanName = orgName.trim();
    if (cleanName.length < 2) {
      const msg = "Please enter an organization name (minimum 2 characters).";
      setCreateOrgError(msg);
      toast.error(msg);
      return;
    }

    const finalSlug = orgSlug.trim().toLowerCase() || suggestSlug(cleanName);
    if (finalSlug && !/^[a-z0-9-]+$/.test(finalSlug)) {
      const msg = "Slug may only contain lowercase letters, numbers, and hyphens.";
      setCreateOrgError(msg);
      toast.error(msg);
      return;
    }

    setCreatingOrg(true);
    const res = await createOrganizationApi(accessToken, {
      name: cleanName,
      slug: finalSlug || undefined,
    });
    setCreatingOrg(false);

    if (!res.ok || !res.data) {
      const msg = res.error ?? "Unable to create organization.";
      setCreateOrgError(msg);
      toast.error(msg);
      return;
    }

    toast.success(`Created isolated workspace '${res.data.organization_name}'`);
    setOrgName("");
    setOrgSlug("");
    await refreshAuth();
    router.push("/dashboard/incidents");
  };

  if (isDemoMode || !user || !accessToken) {
    return (
      <Card className="glass-panel max-w-2xl">
        <CardHeader>
          <CardTitle className="font-heading flex items-center gap-2 text-lg">
            <FlaskConical className="size-5 text-amber-500" />
            Demo Mode Active
          </CardTitle>
          <CardDescription className="text-xs">
            Organization onboarding requires an authenticated Supabase session. Sign in to
            accept an invitation or create an isolated workspace.
          </CardDescription>
        </CardHeader>
        <CardContent className="flex flex-wrap gap-2">
          <Button asChild size="sm">
            <Link href="/login">Sign In</Link>
          </Button>
          <Button asChild size="sm" variant="outline">
            <Link href="/dashboard/incidents">Continue in Demo Mode</Link>
          </Button>
        </CardContent>
      </Card>
    );
  }

  if (activeOrg) {
    return (
      <div className="space-y-6">
        <Card className="glass-panel max-w-2xl">
          <CardHeader>
            <CardTitle className="font-heading flex items-center gap-2 text-lg">
              <CheckCircle2 className="size-5 text-emerald-500" />
              Organization Membership Active
            </CardTitle>
            <CardDescription className="text-xs">
              Your account ({displayEmail}) is authorized in{" "}
              <strong>{activeOrg.organization_name}</strong> (
              {activeOrg.organization_slug}
              ).
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-4">
            <div className="flex flex-wrap items-center gap-2 rounded-lg border border-emerald-500/30 bg-emerald-500/10 p-3 text-xs">
              <ShieldCheck className="size-4 text-emerald-500" />
              <span>Verified server-side RBAC role:</span>
              <Badge variant="success" className="font-mono text-[10px] uppercase">
                {activeRole ?? "viewer"}
              </Badge>
            </div>
            <div className="flex flex-wrap gap-2">
              <Button
                asChild
                size="sm"
                className="bg-[#00D9FF] font-semibold text-[#070B14] hover:bg-[#00D9FF]/90"
              >
                <Link href="/dashboard/incidents">
                  Open Incidents
                  <ArrowRight className="size-3.5" />
                </Link>
              </Button>
              <Button asChild size="sm" variant="outline">
                <Link href="/dashboard/users">Manage Members &amp; Invitations</Link>
              </Button>
            </div>
          </CardContent>
        </Card>
        <DemoDatasetPanel />
      </div>
    );
  }

  return (
    <div className="space-y-6">
      <div>
        <h2 className="font-heading text-xl font-bold">Organization Onboarding</h2>
        <p className="text-muted-foreground text-xs">
          Signed in as <span className="font-mono">{displayEmail}</span>. Join an existing
          organization via an Administrator invitation or create your own isolated
          workspace.
        </p>
      </div>

      <div className="grid gap-6 lg:grid-cols-2">
        {/* Option 1: Accept Invitation */}
        <Card className="glass-panel">
          <CardHeader>
            <CardTitle className="font-heading flex items-center gap-2 text-base">
              <Mail className="size-4 text-[#00D9FF]" />
              Accept Organization Invitation
            </CardTitle>
            <CardDescription className="text-xs">
              Joining an existing organization requires a valid, unexpired invitation
              issued by its Administrator specifically for your verified email.
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-4">
            {inviteActionError && (
              <div
                role="alert"
                className="flex items-start gap-2 rounded-md border border-red-500/40 bg-red-500/10 px-3 py-2 text-xs text-red-400"
              >
                <AlertTriangle className="mt-0.5 size-3.5 shrink-0" />
                <span>{inviteActionError}</span>
              </div>
            )}

            <div className="space-y-2">
              <p className="text-xs font-medium">Pending Invitations for Your Email</p>
              {loadingInvites ? (
                <p className="text-muted-foreground text-xs">Checking invitations...</p>
              ) : invitesError ? (
                <p className="text-xs text-amber-400">{invitesError}</p>
              ) : pendingInvites.length === 0 ? (
                <p className="text-muted-foreground rounded-md border border-dashed px-3 py-2.5 text-xs">
                  No pending invitations found for{" "}
                  <span className="font-mono">{displayEmail}</span>.
                </p>
              ) : (
                <div className="space-y-2">
                  {pendingInvites.map((inv) => (
                    <div
                      key={inv.id}
                      className="flex flex-wrap items-center justify-between gap-2 rounded-lg border p-3 text-xs"
                    >
                      <div className="min-w-0 space-y-0.5">
                        <p className="truncate font-semibold">
                          {inv.organization_name ?? inv.organization_slug}
                        </p>
                        <p className="text-muted-foreground text-[11px]">
                          Role: <span className="font-mono uppercase">{inv.role}</span> ·
                          Expires {new Date(inv.expires_at).toLocaleDateString()}
                        </p>
                      </div>
                      <Button
                        size="xs"
                        disabled={accepting}
                        onClick={() => void handleAcceptInvite({ invitation_id: inv.id })}
                        className="bg-[#00D9FF] font-semibold text-[#070B14] hover:bg-[#00D9FF]/90"
                      >
                        Accept Invitation
                      </Button>
                    </div>
                  ))}
                </div>
              )}
            </div>

            <div className="border-border space-y-2 border-t pt-4">
              <label htmlFor="invite-token-input" className="text-xs font-medium">
                Or Enter Invitation Token
              </label>
              <div className="flex flex-col gap-2 sm:flex-row">
                <Input
                  id="invite-token-input"
                  value={inviteToken}
                  onChange={(e) => setInviteToken(e.target.value)}
                  placeholder="Paste single-use invite token..."
                  className="font-mono text-xs"
                />
                <Button
                  size="sm"
                  variant="outline"
                  disabled={accepting || inviteToken.trim().length < 16}
                  onClick={() => void handleAcceptInvite({ token: inviteToken.trim() })}
                >
                  <KeyRound className="size-3.5" />
                  Redeem
                </Button>
              </div>
            </div>
          </CardContent>
        </Card>

        {/* Option 2: Create Brand-New Isolated Organization */}
        <Card className="glass-panel">
          <CardHeader>
            <CardTitle className="font-heading flex items-center gap-2 text-base">
              <Building2 className="size-4 text-[#6366F1]" />
              Create New Isolated Workspace
            </CardTitle>
            <CardDescription className="text-xs">
              Creates a brand-new empty tenant organization where you are Administrator of{" "}
              <strong>that workspace only</strong>. Does not grant access to any existing
              organization.
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-4">
            {createOrgError && (
              <div
                role="alert"
                className="flex items-start gap-2 rounded-md border border-red-500/40 bg-red-500/10 px-3 py-2 text-xs text-red-400"
              >
                <AlertTriangle className="mt-0.5 size-3.5 shrink-0" />
                <span>{createOrgError}</span>
              </div>
            )}

            <div className="space-y-1">
              <label htmlFor="org-name-input" className="text-xs font-medium">
                Organization Name <span className="text-red-400">*</span>
              </label>
              <Input
                id="org-name-input"
                value={orgName}
                onChange={(e) => {
                  const next = e.target.value;
                  setOrgName(next);
                  if (!orgSlug || orgSlug === suggestSlug(orgName)) {
                    setOrgSlug(suggestSlug(next));
                  }
                  if (createOrgError) setCreateOrgError(null);
                }}
                placeholder="e.g., Acme Security Lab"
              />
            </div>

            <div className="space-y-1">
              <label htmlFor="org-slug-input" className="text-xs font-medium">
                Unique Workspace Slug
              </label>
              <Input
                id="org-slug-input"
                value={orgSlug}
                onChange={(e) => setOrgSlug(e.target.value.toLowerCase())}
                placeholder="e.g., acme-security-lab"
                className="font-mono text-xs"
              />
              <p className="text-muted-foreground text-[11px]">
                Lowercase letters, numbers, and hyphens only. Existing slugs are strictly
                rejected (409 Conflict).
              </p>
            </div>

            <Button
              size="sm"
              disabled={creatingOrg}
              onClick={() => void handleCreateOrg()}
              className="w-full bg-[#00D9FF] font-semibold text-[#070B14] hover:bg-[#00D9FF]/90 sm:w-auto"
            >
              <Building2 className="size-3.5" />
              {creatingOrg ? "Creating Workspace..." : "Create Isolated Workspace"}
            </Button>
          </CardContent>
        </Card>
      </div>

      <Card className="glass-panel border-amber-500/30">
        <CardContent className="flex flex-col gap-3 p-4 text-xs sm:flex-row sm:items-center sm:justify-between">
          <div className="flex items-start gap-2.5 sm:items-center">
            <FlaskConical className="mt-0.5 size-4 shrink-0 text-amber-500 sm:mt-0" />
            <span>
              Want to explore synthetic incidents without joining an organization yet?
              Switch to a genuinely isolated Demo Mode session (signs out live auth).
            </span>
          </div>
          <Button
            size="xs"
            variant="outline"
            onClick={async () => {
              await switchToDemoMode();
              toast.info("Switched to isolated Demo Mode");
              router.push("/dashboard/incidents");
            }}
          >
            Switch to Demo Mode
          </Button>
        </CardContent>
      </Card>
    </div>
  );
}
