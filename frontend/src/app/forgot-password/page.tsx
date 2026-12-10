"use client";

import Link from "next/link";
import { useState } from "react";
import { zodResolver } from "@hookform/resolvers/zod";
import { CheckCircle2, Mail } from "lucide-react";
import { useForm } from "react-hook-form";
import { toast } from "sonner";
import { z } from "zod";

import { useAuth } from "@/components/auth/auth-context";
import { AuthShell } from "@/components/auth/auth-shell";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { createSupabaseBrowserClient } from "@/lib/supabase/client";

const recoverySchema = z.object({
  email: z.string().email("Enter a valid operator email"),
});

type RecoveryValues = z.infer<typeof recoverySchema>;

export default function ForgotPasswordPage() {
  const { isSupabaseEnabled } = useAuth();
  const [submittedEmail, setSubmittedEmail] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  const form = useForm<RecoveryValues>({
    resolver: zodResolver(recoverySchema),
    defaultValues: { email: "" },
  });

  const onSubmit = async (values: RecoveryValues) => {
    const supabase = createSupabaseBrowserClient();

    if (!supabase || !isSupabaseEnabled) {
      setSubmittedEmail(values.email);
      toast.success("Password recovery preview triggered (Demo Mode)");
      return;
    }

    setSubmitting(true);
    const { error } = await supabase.auth.resetPasswordForEmail(values.email.trim(), {
      redirectTo: `${window.location.origin}/auth/callback?next=/reset-password`,
    });
    setSubmitting(false);

    if (error) {
      toast.error("Unable to send reset link", { description: error.message });
      return;
    }

    setSubmittedEmail(values.email.trim());
    toast.success("Password reset link dispatched", {
      description: `Check ${values.email} for recovery instructions.`,
    });
  };

  return (
    <AuthShell
      title="Password Recovery"
      subtitle="Request a secure operator credential reset link"
    >
      <Card className="glass-panel">
        <CardContent className="pt-6">
          {submittedEmail ? (
            <div className="space-y-4 text-center">
              <div className="mx-auto flex size-12 items-center justify-center rounded-full border border-emerald-500/30 bg-emerald-500/10 text-emerald-500">
                <CheckCircle2 className="size-6" />
              </div>
              <p className="text-sm font-medium">Recovery request sent</p>
              <p className="text-muted-foreground text-xs">
                If an account exists for{" "}
                <span className="text-foreground font-mono">{submittedEmail}</span>, a
                password reset link has been issued.
              </p>
              <Button variant="outline" className="w-full" asChild>
                <Link href="/login">Return to Sign In</Link>
              </Button>
            </div>
          ) : (
            <form onSubmit={form.handleSubmit(onSubmit)} className="space-y-4">
              <div className="space-y-1.5">
                <label htmlFor="recovery-email" className="text-xs font-medium">
                  Registered Operator Email
                </label>
                <Input
                  id="recovery-email"
                  type="email"
                  placeholder="analyst@organization.com"
                  {...form.register("email")}
                />
                {form.formState.errors.email && (
                  <p className="text-destructive text-xs">
                    {form.formState.errors.email.message}
                  </p>
                )}
              </div>

              <Button
                type="submit"
                disabled={submitting}
                className="w-full bg-[#00D9FF] text-[#070B14] hover:bg-[#00D9FF]/90"
              >
                <Mail className="size-4" />
                {submitting ? "Sending..." : "Send Recovery Instructions"}
              </Button>

              <p className="text-muted-foreground text-center text-xs">
                Remembered your password?{" "}
                <Link href="/login" className="text-primary font-medium hover:underline">
                  Back to Sign In
                </Link>
              </p>
            </form>
          )}
        </CardContent>
      </Card>
    </AuthShell>
  );
}
