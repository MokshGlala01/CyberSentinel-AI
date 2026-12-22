"use client";

import Link from "next/link";
import { useRouter } from "next/navigation";
import { useState } from "react";
import { zodResolver } from "@hookform/resolvers/zod";
import { ShieldCheck, UserPlus } from "lucide-react";
import { useForm } from "react-hook-form";
import { toast } from "sonner";
import { z } from "zod";

import { useAuth } from "@/components/auth/auth-context";
import { AuthShell } from "@/components/auth/auth-shell";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { createSupabaseBrowserClient } from "@/lib/supabase/client";

const registerSchema = z
  .object({
    fullName: z.string().min(2, "Full name is required"),
    email: z.string().email("Enter a valid work email"),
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
  const { isSupabaseEnabled, enterDemoMode } = useAuth();
  const [submitting, setSubmitting] = useState(false);

  const form = useForm<RegisterValues>({
    resolver: zodResolver(registerSchema),
    defaultValues: {
      fullName: "",
      email: "",
      password: "",
      confirmPassword: "",
    },
  });

  const onSubmit = async (values: RegisterValues) => {
    const supabase = createSupabaseBrowserClient();

    if (!supabase || !isSupabaseEnabled) {
      enterDemoMode();
      toast.success("Demo operator profile created", {
        description: `Demo preview initialized for ${values.email}`,
      });
      router.push("/dashboard");
      return;
    }

    setSubmitting(true);
    const { data, error } = await supabase.auth.signUp({
      email: values.email.trim(),
      password: values.password,
      options: {
        data: {
          full_name: values.fullName.trim(),
        },
        emailRedirectTo: `${window.location.origin}/auth/callback`,
      },
    });
    setSubmitting(false);

    if (error) {
      toast.error("Registration failed", {
        description: error.message,
      });
      return;
    }

    if (data.session) {
      toast.success("Account created and signed in");
      router.push("/dashboard");
      return;
    }

    if (
      data.user &&
      Array.isArray(data.user.identities) &&
      data.user.identities.length === 0
    ) {
      toast.info("Account may already exist", {
        description:
          "If this email is already registered, Supabase does not send a new verification email. Try signing in or using Forgot Password.",
      });
      router.push("/login");
      return;
    }

    toast.success("Registration submitted", {
      description: "Check your inbox and spam folder to verify your account.",
    });
    router.push(`/auth/verify-email?email=${encodeURIComponent(values.email.trim())}`);
  };

  return (
    <AuthShell
      title="Register SOC Operator"
      subtitle="New accounts start with least-privilege access assigned by an Administrator"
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
                placeholder="m.patel@organization.com"
                {...form.register("email")}
              />
              {form.formState.errors.email && (
                <p className="text-destructive text-xs">
                  {form.formState.errors.email.message}
                </p>
              )}
            </div>

            <div className="border-border bg-background/70 text-muted-foreground flex items-center gap-2 rounded-lg border px-3 py-2 text-xs">
              <ShieldCheck className="text-primary size-4 shrink-0" />
              <span>
                Organization membership &amp; RBAC role (`Administrator`, `SOC Analyst`,
                `Viewer`) are provisioned server-side to prevent privilege escalation.
              </span>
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
              disabled={submitting}
              className="w-full bg-[#00D9FF] text-[#070B14] hover:bg-[#00D9FF]/90"
            >
              <UserPlus className="size-4" />
              {submitting ? "Creating Account..." : "Create Operator Account"}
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
