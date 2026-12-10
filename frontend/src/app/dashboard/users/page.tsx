"use client";

import { ShieldCheck, Users } from "lucide-react";
import { toast } from "sonner";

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

export default function UsersPage() {
  return (
    <div className="space-y-6">
      <div className="flex flex-col justify-between gap-3 sm:flex-row sm:items-center">
        <div>
          <h2 className="font-heading text-xl font-bold">Users & RBAC Permissions</h2>
          <p className="text-muted-foreground text-xs">
            Role-based access control directory (Demo UI; Supabase Auth & RLS activate in
            Phase 3).
          </p>
        </div>
        <Button
          size="sm"
          onClick={() =>
            toast.info("User invite workflow activates with Supabase Auth in Phase 3")
          }
        >
          <Users className="size-4" />
          Invite Operator (Placeholder)
        </Button>
      </div>

      <Card className="glass-panel">
        <CardHeader>
          <CardTitle className="flex items-center gap-2 text-base">
            <ShieldCheck className="size-4 text-[#00D9FF]" />
            SOC Operator Directory (Demo)
          </CardTitle>
        </CardHeader>
        <CardContent>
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
        </CardContent>
      </Card>
    </div>
  );
}
