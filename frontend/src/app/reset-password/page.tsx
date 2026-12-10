"use client";

import Link from "next/link";
import { useRouter } from "next/navigation";
import { useState } from "react";
import { zodResolver } from "@hookform/resolvers/zod";
import { KeyRound } from "lucide-react";
import { useForm } from "react-hook-form";
import { toast } from "sonner";
import { z } from "zod";

import { useAuth } from "@/components/auth/auth-context";
import { AuthShell } from "@/components/auth/auth-shell";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { createSupabaseBrowserClient } from "@/lib/supabase/client";

const resetSchema = z
  .object({
    password: z.string().min(8, "Minimum 8 characters required"),
    confirmPassword: z.string().min(8, "Confirm your new password"),
  })
  .refine((data) => data.password === data.confirmPassword, {
    message: "Passwords do not match",
    path: ["confirmPassword"],
  });

type ResetValues = z.infer<typeof resetSchema>;

export default function ResetPasswordPage() {
  const router = useRouter();
  const { isSupabaseEnabled } = useAuth();
  const [submitting, setSubmitting] = useState(false);

  const form = useForm<ResetValues>({
    resolver: zodResolver(resetSchema),
    defaultValues: { password: "", confirmPassword: "" },
  });

  const onSubmit = async (values: ResetValues) => {
    const supabase = createSupabaseBrowserClient();
    if (!supabase || !isSupabaseEnabled) {
      toast.info("Password updated in Demo Mode preview");
      router.push("/login");
      return;
    }

    setSubmitting(true);
    const { error } = await supabase.auth.updateUser({
      password: values.password,
    });
    setSubmitting(false);

    if (error) {
      toast.error("Password reset failed", { description: error.message });
      return;
    }

    toast.success("Password updated successfully");
    router.push("/dashboard");
  };

  return (
    <AuthShell
      title="Reset Password"
      subtitle="Choose a strong new credential for your SOC operator account"
    >
      <Card className="glass-panel">
        <CardContent className="pt-6">
          <form onSubmit={form.handleSubmit(onSubmit)} className="space-y-4">
            <div className="space-y-1.5">
              <label htmlFor="reset-password" className="text-xs font-medium">
                New Password
              </label>
              <Input
                id="reset-password"
                type="password"
                placeholder="••••••••••••"
                {...form.register("password")}
              />
              {form.formState.errors.password && (
                <p className="text-destructive text-xs">
                  {form.formState.errors.password.message}
                </p>
              )}
            </div>

            <div className="space-y-1.5">
              <label htmlFor="reset-confirm" className="text-xs font-medium">
                Confirm New Password
              </label>
              <Input
                id="reset-confirm"
                type="password"
                placeholder="••••••••••••"
                {...form.register("confirmPassword")}
              />
              {form.formState.errors.confirmPassword && (
                <p className="text-destructive text-xs">
                  {form.formState.errors.confirmPassword.message}
                </p>
              )}
            </div>

            <Button
              type="submit"
              disabled={submitting}
              className="w-full bg-[#00D9FF] text-[#070B14] hover:bg-[#00D9FF]/90"
            >
              <KeyRound className="size-4" />
              {submitting ? "Updating Password..." : "Update Password"}
            </Button>
          </form>

          <p className="text-muted-foreground mt-5 text-center text-xs">
            <Link href="/login" className="text-primary font-medium hover:underline">
              Return to Sign In
            </Link>
          </p>
        </CardContent>
      </Card>
    </AuthShell>
  );
}
