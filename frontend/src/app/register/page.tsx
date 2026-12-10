"use client";

import Link from "next/link";
import { useRouter } from "next/navigation";
import { zodResolver } from "@hookform/resolvers/zod";
import { UserPlus } from "lucide-react";
import { useForm } from "react-hook-form";
import { toast } from "sonner";
import { z } from "zod";

import { AuthShell } from "@/components/auth/auth-shell";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { Input } from "@/components/ui/input";

const registerSchema = z
  .object({
    fullName: z.string().min(2, "Full name is required"),
    email: z.string().email("Enter a valid work email"),
    role: z.enum(["soc_analyst", "incident_responder", "admin", "viewer"]),
    password: z.string().min(8, "Minimum 8 characters required"),
    confirmPassword: z.string().min(8, "Confirm your password"),
  })
  .refine((data) => data.password === data.confirmPassword, {
    message: "Passwords do not match",
    path: ["confirmPassword"],
  });

type RegisterValues = z.infer<typeof registerSchema>;

export default function RegisterPage() {
  const router = useRouter();

  const form = useForm<RegisterValues>({
    resolver: zodResolver(registerSchema),
    defaultValues: {
      fullName: "",
      email: "",
      role: "soc_analyst",
      password: "",
      confirmPassword: "",
    },
  });

  const onSubmit = (values: RegisterValues) => {
    toast.success("Demo operator profile created", {
      description: `Role "${values.role}" preview initialized for ${values.email}`,
    });
    router.push("/dashboard");
  };

  return (
    <AuthShell
      title="Register SOC Operator"
      subtitle="Provision role-scoped access for Phase 2 UI evaluation"
    >
      <Card className="glass-panel">
        <CardContent className="pt-6">
          <form onSubmit={form.handleSubmit(onSubmit)} className="space-y-4">
            <div className="space-y-1.5">
              <label htmlFor="reg-name" className="text-xs font-medium">
                Full Name
              </label>
              <Input
                id="reg-name"
                placeholder="Meera Patel"
                {...form.register("fullName")}
              />
              {form.formState.errors.fullName && (
                <p className="text-destructive text-xs">
                  {form.formState.errors.fullName.message}
                </p>
              )}
            </div>

            <div className="space-y-1.5">
              <label htmlFor="reg-email" className="text-xs font-medium">
                Work Email
              </label>
              <Input
                id="reg-email"
                type="email"
                placeholder="m.patel@cybersentinel.demo"
                {...form.register("email")}
              />
              {form.formState.errors.email && (
                <p className="text-destructive text-xs">
                  {form.formState.errors.email.message}
                </p>
              )}
            </div>

            <div className="space-y-1.5">
              <label htmlFor="reg-role" className="text-xs font-medium">
                RBAC Role
              </label>
              <select
                id="reg-role"
                className="border-input bg-background focus-visible:border-ring focus-visible:ring-ring/50 h-9 w-full rounded-md border px-3 text-sm outline-none focus-visible:ring-[3px]"
                {...form.register("role")}
              >
                <option value="soc_analyst">SOC Analyst</option>
                <option value="incident_responder">Incident Responder</option>
                <option value="admin">Security Admin</option>
                <option value="viewer">Executive Viewer</option>
              </select>
            </div>

            <div className="grid gap-3 sm:grid-cols-2">
              <div className="space-y-1.5">
                <label htmlFor="reg-password" className="text-xs font-medium">
                  Password
                </label>
                <Input
                  id="reg-password"
                  type="password"
                  placeholder="••••••••"
                  {...form.register("password")}
                />
                {form.formState.errors.password && (
                  <p className="text-destructive text-xs">
                    {form.formState.errors.password.message}
                  </p>
                )}
              </div>

              <div className="space-y-1.5">
                <label htmlFor="reg-confirm" className="text-xs font-medium">
                  Confirm Password
                </label>
                <Input
                  id="reg-confirm"
                  type="password"
                  placeholder="••••••••"
                  {...form.register("confirmPassword")}
                />
                {form.formState.errors.confirmPassword && (
                  <p className="text-destructive text-xs">
                    {form.formState.errors.confirmPassword.message}
                  </p>
                )}
              </div>
            </div>

            <Button
              type="submit"
              className="w-full bg-[#00D9FF] text-[#070B14] hover:bg-[#00D9FF]/90"
            >
              <UserPlus className="size-4" />
              Create Demo Operator Account
            </Button>
          </form>

          <p className="text-muted-foreground mt-5 text-center text-xs">
            Already registered?{" "}
            <Link href="/login" className="text-primary font-medium hover:underline">
              Sign in
            </Link>
          </p>
        </CardContent>
      </Card>
    </AuthShell>
  );
}
