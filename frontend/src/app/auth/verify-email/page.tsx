"use client";

import Link from "next/link";
import { Suspense, useState } from "react";
import { useSearchParams } from "next/navigation";
import { MailCheck, RefreshCw } from "lucide-react";
import { toast } from "sonner";

import { AuthShell } from "@/components/auth/auth-shell";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { createSupabaseBrowserClient } from "@/lib/supabase/client";

function VerifyEmailContent() {
  const searchParams = useSearchParams();
  const email = searchParams.get("email") ?? "";
  const [resending, setResending] = useState(false);

  const handleResend = async () => {
    const supabase = createSupabaseBrowserClient();
    if (!supabase || !email) {
      toast.info("Enter your email on /register to resend verification.");
      return;
    }
    setResending(true);
    const { error } = await supabase.auth.resend({
      type: "signup",
      email,
      options: {
        emailRedirectTo: `${window.location.origin}/auth/callback`,
      },
    });
    setResending(false);

    if (error) {
      toast.error("Unable to resend verification email", {
        description: error.message,
      });
      return;
    }
    toast.success("Verification email resent", {
      description: `Check ${email} for the confirmation link.`,
    });
  };

  return (
    <Card className="glass-panel">
      <CardContent className="space-y-4 pt-6 text-center">
        <div className="mx-auto flex size-12 items-center justify-center rounded-full border border-[#00D9FF]/30 bg-[#00D9FF]/10 text-[#00D9FF]">
          <MailCheck className="size-6" />
        </div>
        <h2 className="font-heading text-lg font-semibold">Verify Your Email</h2>
        <p className="text-muted-foreground text-xs leading-relaxed">
          We sent a verification link{email ? ` to ` : "."}
          {email && <span className="text-foreground font-mono">{email}</span>}. Confirm
          your address before signing in to the SOC console.
        </p>
        <p className="text-muted-foreground/90 text-[11px] leading-relaxed">
          No email after a few minutes? Check your spam folder, confirm you haven&apos;t
          already verified this account, or verify custom SMTP / rate limits in Supabase
          Authentication settings (built-in email is heavily rate-limited).
        </p>

        <div className="flex flex-col gap-2 pt-2">
          {email && (
            <Button
              type="button"
              variant="outline"
              disabled={resending}
              onClick={() => void handleResend()}
            >
              <RefreshCw className={`size-4 ${resending ? "animate-spin" : ""}`} />
              Resend Verification Email
            </Button>
          )}
          <Button asChild className="bg-[#00D9FF] text-[#070B14] hover:bg-[#00D9FF]/90">
            <Link href="/login">Continue to Sign In</Link>
          </Button>
        </div>
      </CardContent>
    </Card>
  );
}

export default function VerifyEmailPage() {
  return (
    <AuthShell
      title="Email Verification"
      subtitle="Confirm your operator email address to activate your session"
    >
      <Suspense fallback={<div className="text-center text-xs">Loading...</div>}>
        <VerifyEmailContent />
      </Suspense>
    </AuthShell>
  );
}
