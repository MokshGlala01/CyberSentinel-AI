"use client";

import Link from "next/link";
import { useCallback, useEffect, useState } from "react";
import {
  AlertTriangle,
  Building2,
  Copy,
  Mail,
  ShieldCheck,
  Trash2,
  UserPlus,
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
import { Input } from "@/components/ui/input";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { DEMO_USERS } from "@/data/demo-soc-data";
import {
  createOrganizationInvitationApi,
  fetchOrganizationInvitationsApi,
  fetchOrganizationMembers,
  revokeOrganizationInvitationApi,
  updateOrganizationMemberRole,
  type OrganizationInvitationRecord,
  type OrganizationMemberRecord,
  type RoleType,
} from "@/lib/api";

export default function UsersPage() {
  const { accessToken, activeOrgId, activeRole, isDemoMode, user } = useAuth();
  const [liveMembers, setLiveMembers] = useState<OrganizationMemberRecord[] | null>(null);
  const [invitations, setInvitations] = useState<OrganizationInvitationRecord[]>([]);
  const [inviteOpen, setInviteOpen] = useState(false);
  const [inviteEmail, setInviteEmail] = useState("");
  const [inviteRole, setInviteRole] = useState<RoleType>("viewer");
  const [inviteHours, setInviteHours] = useState(72);
  const [creatingInvite, setCreatingInvite] = useState(false);
  const [inviteError, setInviteError] = useState<string | null>(null);
  const [createdToken, setCreatedToken] = useState<string | null>(null);

  const isAdmin = activeRole === "administrator";
  const isAuthenticatedWithoutOrg = !isDemoMode && Boolean(user) && !activeOrgId;

  const loadLiveDirectory = useCallback(async () => {
    if (!accessToken || !activeOrgId || isDemoMode) return;
    const membersRes = await fetchOrganizationMembers(accessToken, activeOrgId);
    if (membersRes.ok && membersRes.data) {
      setLiveMembers(membersRes.data);
    }
    if (isAdmin) {
      const invRes = await fetchOrganizationInvitationsApi(accessToken, activeOrgId);
      if (invRes.ok && invRes.data) {
        setInvitations(invRes.data);
      }
    }
  }, [accessToken, activeOrgId, isAdmin, isDemoMode]);

  useEffect(() => {
    const id = requestAnimationFrame(() => {
      void loadLiveDirectory();
    });
    return () => cancelAnimationFrame(id);
  }, [loadLiveDirectory]);

  const handleRoleChange = async (membershipId: string, nextRole: RoleType) => {
    if (!accessToken || !activeOrgId) return;
    const res = await updateOrganizationMemberRole(
      accessToken,
      membershipId,
      nextRole,
      activeOrgId
    );
    if (!res.ok || !res.data) {
      toast.error("Role update rejected", { description: res.error });
      return;
    }
    setLiveMembers((prev) =>
      prev ? prev.map((m) => (m.membership_id === membershipId ? res.data! : m)) : prev
    );
    toast.success(`Role updated to ${nextRole}`);
  };

  const handleCreateInvite = async () => {
    if (!accessToken || !activeOrgId) return;
    setInviteError(null);
    setCreatedToken(null);
    if (!inviteEmail.trim().includes("@")) {
      setInviteError("Please enter a valid operator email address.");
      return;
    }
    setCreatingInvite(true);
    const res = await createOrganizationInvitationApi(
      accessToken,
      {
        email: inviteEmail.trim().toLowerCase(),
        role: inviteRole,
        expires_in_hours: inviteHours,
      },
      activeOrgId
    );
    setCreatingInvite(false);
    if (!res.ok || !res.data) {
      setInviteError(res.error ?? "Unable to create invitation.");
      toast.error(res.error ?? "Unable to create invitation.");
      return;
    }
    setCreatedToken(res.data.invite_token);
    toast.success(`Invitation created for ${res.data.email} (${res.data.role})`);
    setInviteEmail("");
    await loadLiveDirectory();
  };

  const handleRevokeInvite = async (invitationId: string) => {
    if (!accessToken || !activeOrgId) return;
    const res = await revokeOrganizationInvitationApi(
      accessToken,
      invitationId,
      activeOrgId
    );
    if (!res.ok) {
      toast.error(res.error ?? "Unable to revoke invitation.");
      return;
    }
    toast.success("Invitation revoked");
    await loadLiveDirectory();
  };

  if (isAuthenticatedWithoutOrg) {
    return (
      <Card className="glass-panel max-w-2xl">
        <CardHeader>
          <CardTitle className="font-heading flex items-center gap-2 text-base">
            <Building2 className="size-4 text-amber-500" />
            Organization Membership Required
          </CardTitle>
          <CardDescription className="text-xs">
            You are authenticated with Supabase Auth, but your account does not belong to
            any organization yet. Complete onboarding before viewing or managing members.
          </CardDescription>
        </CardHeader>
        <CardContent>
          <Button
            asChild
            size="sm"
            className="bg-[#00D9FF] font-semibold text-[#070B14] hover:bg-[#00D9FF]/90"
          >
            <Link href="/dashboard/onboarding">Set Up Organization</Link>
          </Button>
        </CardContent>
      </Card>
    );
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-col justify-between gap-3 sm:flex-row sm:items-center">
        <div>
          <h2 className="font-heading text-xl font-bold">Users &amp; RBAC Permissions</h2>
          <p className="text-muted-foreground text-xs">
            {liveMembers
              ? "Live organization members governed by server-side RBAC & RLS."
              : "Role-based access control directory (Demo Mode)."}
          </p>
        </div>
        <Button
          size="sm"
          disabled={!isDemoMode && !isAdmin}
          onClick={() => {
            if (isDemoMode) {
              toast.info(
                "Sign in as an Administrator to issue hashed, expiring invitations."
              );
              return;
            }
            setInviteError(null);
            setCreatedToken(null);
            setInviteOpen(true);
          }}
          className={
            isAdmin
              ? "bg-[#00D9FF] font-semibold text-[#070B14] hover:bg-[#00D9FF]/90"
              : undefined
          }
        >
          <UserPlus className="size-4" />
          {isAdmin || isDemoMode ? "Invite Operator" : "Admin Only"}
        </Button>
      </div>

      <Card className="glass-panel">
        <CardHeader>
          <CardTitle className="flex items-center gap-2 text-base">
            <ShieldCheck className="size-4 text-[#00D9FF]" />
            {liveMembers
              ? "Organization Members (Live)"
              : "SOC Operator Directory (Demo)"}
          </CardTitle>
        </CardHeader>
        <CardContent>
          {liveMembers ? (
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Operator</TableHead>
                  <TableHead>Email</TableHead>
                  <TableHead>Role</TableHead>
                  <TableHead>Joined</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {liveMembers.map((member) => (
                  <TableRow key={member.membership_id}>
                    <TableCell className="text-xs font-medium">
                      {member.full_name ?? "—"}
                    </TableCell>
                    <TableCell className="text-muted-foreground font-mono text-xs">
                      {member.email}
                    </TableCell>
                    <TableCell>
                      {isAdmin ? (
                        <select
                          aria-label={`Role for ${member.email}`}
                          value={member.role}
                          onChange={(e) =>
                            void handleRoleChange(
                              member.membership_id,
                              e.target.value as RoleType
                            )
                          }
                          className="border-input bg-background h-8 rounded-md border px-2 font-mono text-xs"
                        >
                          <option value="administrator">administrator</option>
                          <option value="soc_analyst">soc_analyst</option>
                          <option value="viewer">viewer</option>
                        </select>
                      ) : (
                        <Badge variant="purple">{member.role}</Badge>
                      )}
                    </TableCell>
                    <TableCell className="text-muted-foreground font-mono text-xs">
                      {new Date(member.joined_at).toLocaleDateString()}
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          ) : (
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Operator</TableHead>
                  <TableHead>Email</TableHead>
                  <TableHead>Role</TableHead>
                  <TableHead>MFA</TableHead>
                  <TableHead>Last Active</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {DEMO_USERS.map((demoUser) => (
                  <TableRow key={demoUser.id}>
                    <TableCell className="text-xs font-medium">{demoUser.name}</TableCell>
                    <TableCell className="text-muted-foreground font-mono text-xs">
                      {demoUser.email}
                    </TableCell>
                    <TableCell>
                      <Badge variant="purple">{demoUser.role}</Badge>
                    </TableCell>
                    <TableCell>
                      <Badge variant={demoUser.mfaEnabled ? "success" : "warning"}>
                        {demoUser.mfaEnabled ? "Enforced" : "Pending"}
                      </Badge>
                    </TableCell>
                    <TableCell className="text-muted-foreground font-mono text-xs">
                      {demoUser.lastActive}
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          )}
        </CardContent>
      </Card>

      {isAdmin && invitations.length > 0 && (
        <Card className="glass-panel">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <Mail className="size-4 text-[#6366F1]" />
              Organization Invitations
            </CardTitle>
            <CardDescription className="text-xs">
              Expiring single-use invitations stored as SHA-256 hashes only.
            </CardDescription>
          </CardHeader>
          <CardContent>
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Email</TableHead>
                  <TableHead>Role</TableHead>
                  <TableHead>Status</TableHead>
                  <TableHead>Expires</TableHead>
                  <TableHead className="text-right">Action</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {invitations.map((inv) => (
                  <TableRow key={inv.id}>
                    <TableCell className="font-mono text-xs">{inv.email}</TableCell>
                    <TableCell>
                      <Badge variant="purple" className="font-mono text-[10px]">
                        {inv.role}
                      </Badge>
                    </TableCell>
                    <TableCell>
                      <Badge
                        variant={
                          inv.status === "accepted"
                            ? "success"
                            : inv.status === "pending"
                              ? "warning"
                              : "outline"
                        }
                        className="font-mono text-[10px] uppercase"
                      >
                        {inv.status}
                      </Badge>
                    </TableCell>
                    <TableCell className="text-muted-foreground font-mono text-xs">
                      {new Date(inv.expires_at).toLocaleString()}
                    </TableCell>
                    <TableCell className="text-right">
                      {inv.status === "pending" && (
                        <Button
                          size="xs"
                          variant="outline"
                          onClick={() => void handleRevokeInvite(inv.id)}
                        >
                          <Trash2 className="size-3" />
                          Revoke
                        </Button>
                      )}
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </CardContent>
        </Card>
      )}

      <Dialog open={inviteOpen} onOpenChange={setInviteOpen}>
        <DialogContent className="max-w-md">
          <DialogHeader>
            <DialogTitle className="font-heading flex items-center gap-2 text-base">
              <UserPlus className="size-4 text-[#00D9FF]" />
              Invite Operator
            </DialogTitle>
            <DialogDescription className="text-xs">
              Issues a single-use, email-bound invitation token (SHA-256 hashed in
              PostgreSQL). Role defaults to least-privilege Viewer.
            </DialogDescription>
          </DialogHeader>

          <div className="space-y-3">
            {inviteError && (
              <div
                role="alert"
                className="flex items-start gap-2 rounded-md border border-red-500/40 bg-red-500/10 px-3 py-2 text-xs text-red-400"
              >
                <AlertTriangle className="mt-0.5 size-3.5 shrink-0" />
                <span>{inviteError}</span>
              </div>
            )}

            <div className="space-y-1">
              <label htmlFor="inv-email" className="text-xs font-medium">
                Operator Email
              </label>
              <Input
                id="inv-email"
                type="email"
                value={inviteEmail}
                onChange={(e) => setInviteEmail(e.target.value)}
                placeholder="analyst@example.com"
              />
            </div>

            <div className="grid grid-cols-2 gap-3">
              <div className="space-y-1">
                <label htmlFor="inv-role" className="text-xs font-medium">
                  Assigned Role
                </label>
                <select
                  id="inv-role"
                  value={inviteRole}
                  onChange={(e) => setInviteRole(e.target.value as RoleType)}
                  className="border-input bg-background h-9 w-full rounded-md border px-2 font-mono text-xs"
                >
                  <option value="viewer">viewer</option>
                  <option value="soc_analyst">soc_analyst</option>
                  <option value="administrator">administrator</option>
                </select>
              </div>
              <div className="space-y-1">
                <label htmlFor="inv-hours" className="text-xs font-medium">
                  Expires (hours)
                </label>
                <Input
                  id="inv-hours"
                  type="number"
                  min={1}
                  max={168}
                  value={inviteHours}
                  onChange={(e) => setInviteHours(Number(e.target.value) || 72)}
                />
              </div>
            </div>

            {createdToken && (
              <div className="space-y-1.5 rounded-md border border-emerald-500/40 bg-emerald-500/10 p-3 text-xs">
                <p className="font-medium text-emerald-400">
                  One-time invitation token (copy and share securely):
                </p>
                <div className="flex items-center gap-2">
                  <code className="bg-background min-w-0 flex-1 truncate rounded border px-2 py-1 font-mono text-[11px]">
                    {createdToken}
                  </code>
                  <Button
                    size="xs"
                    variant="outline"
                    onClick={() => {
                      void navigator.clipboard.writeText(createdToken);
                      toast.success("Copied invite token");
                    }}
                  >
                    <Copy className="size-3" />
                  </Button>
                </div>
              </div>
            )}

            <div className="flex justify-end gap-2 pt-2">
              <Button variant="outline" size="sm" onClick={() => setInviteOpen(false)}>
                Close
              </Button>
              <Button
                size="sm"
                disabled={creatingInvite}
                onClick={() => void handleCreateInvite()}
                className="bg-[#00D9FF] font-semibold text-[#070B14] hover:bg-[#00D9FF]/90"
              >
                {creatingInvite ? "Issuing..." : "Create Invitation"}
              </Button>
            </div>
          </div>
        </DialogContent>
      </Dialog>
    </div>
  );
}
