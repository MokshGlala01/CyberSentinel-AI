"use client";

import { useEffect, useState } from "react";
import { ShieldCheck, Users } from "lucide-react";
import { toast } from "sonner";

import { useAuth } from "@/components/auth/auth-context";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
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
  fetchOrganizationMembers,
  updateOrganizationMemberRole,
  type OrganizationMemberRecord,
  type RoleType,
} from "@/lib/api";

export default function UsersPage() {
  const { accessToken, activeOrgId, activeRole, isDemoMode } = useAuth();
  const [liveMembers, setLiveMembers] = useState<OrganizationMemberRecord[] | null>(null);
  const isAdmin = activeRole === "administrator";

  useEffect(() => {
    if (!accessToken || !activeOrgId || isDemoMode) {
      return;
    }
    let active = true;
    void fetchOrganizationMembers(accessToken, activeOrgId).then((res) => {
      if (!active) return;
      if (res.ok && res.data) {
        setLiveMembers(res.data);
      }
    });
    return () => {
      active = false;
    };
  }, [accessToken, activeOrgId, isDemoMode]);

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

  return (
    <div className="space-y-6">
      <div className="flex flex-col justify-between gap-3 sm:flex-row sm:items-center">
        <div>
          <h2 className="font-heading text-xl font-bold">Users &amp; RBAC Permissions</h2>
          <p className="text-muted-foreground text-xs">
            {liveMembers
              ? "Live organization members governed by server-side RBAC & RLS."
              : "Role-based access control directory (Demo fallback until DB migration & auth login)."}
          </p>
        </div>
        <Button
          size="sm"
          disabled={Boolean(liveMembers) && !isAdmin}
          onClick={() =>
            toast.info(
              isAdmin
                ? "Operators register at /register and are added via POST /api/v1/organizations/members"
                : "Only Administrators can manage organization members."
            )
          }
        >
          <Users className="size-4" />
          {isAdmin ? "Add Member Guide" : "Admin Only"}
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
                {DEMO_USERS.map((user) => (
                  <TableRow key={user.id}>
                    <TableCell className="text-xs font-medium">{user.name}</TableCell>
                    <TableCell className="text-muted-foreground font-mono text-xs">
                      {user.email}
                    </TableCell>
                    <TableCell>
                      <Badge variant="purple">{user.role}</Badge>
                    </TableCell>
                    <TableCell>
                      <Badge variant={user.mfaEnabled ? "success" : "warning"}>
                        {user.mfaEnabled ? "Enforced" : "Pending"}
                      </Badge>
                    </TableCell>
                    <TableCell className="text-muted-foreground font-mono text-xs">
                      {user.lastActive}
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          )}
        </CardContent>
      </Card>
    </div>
  );
}
