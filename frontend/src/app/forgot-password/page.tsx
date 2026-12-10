"use client";

import Link from "next/link";
import { useState } from "react";
import { zodResolver } from "@hookform/resolvers/zod";
import { CheckCircle2, Mail } from "lucide-react";
import { useForm } from "react-hook-form";
import { toast } from "sonner";
import { z } from "zod";

import { AuthShell } from "@/components/auth/auth-shell";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { Input } from "@/components/ui/input";

const recoverySchema = z.object({
  email: z.string().email("Enter a valid operator email"),
});

type RecoveryValues = z.infer<typeof recoverySchema>;

export default function ForgotPasswordPage() {
  const [submittedEmail, setSubmittedEmail] = useState<string | null>(null);

  const form = useForm<RecoveryValues>({
    resolver: zodResolver(recoverySchema),
    defaultValues: { email: "" },
  });

  const onSubmit = (values: RecoveryValues) => {
    setSubmittedEmail(values.email);
    toast.success("Password recovery preview triggered", {
      description: "Supabase email reset links will be sent in Phase 3.",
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
              <p className="text-sm font-medium">Recovery request recorded (Demo)</p>
              <p className="text-muted-foreground text-xs">
                In Phase 3, a Supabase Auth reset link will be dispatched to{" "}
                <span className="text-foreground font-mono">{submittedEmail}</span>.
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
                  placeholder="analyst@cybersentinel.demo"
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
                className="w-full bg-[#00D9FF] text-[#070B14] hover:bg-[#00D9FF]/90"
              >
                <Mail className="size-4" />
                Send Recovery Instructions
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
