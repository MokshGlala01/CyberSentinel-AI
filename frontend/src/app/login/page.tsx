"use client";

import Link from "next/link";
import { useRouter } from "next/navigation";
import { useState } from "react";
import { zodResolver } from "@hookform/resolvers/zod";
import { Eye, EyeOff, FlaskConical, LogIn } from "lucide-react";
import { useForm } from "react-hook-form";
import { toast } from "sonner";
import { z } from "zod";

import { useAuth } from "@/components/auth/auth-context";
import { AuthShell } from "@/components/auth/auth-shell";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { createSupabaseBrowserClient } from "@/lib/supabase/client";

const loginSchema = z.object({
  email: z.string().email("Enter a valid operator email"),
  password: z.string().min(8, "Password must be at least 8 characters"),
});

type LoginValues = z.infer<typeof loginSchema>;

export default function LoginPage() {
  const router = useRouter();
  const { isSupabaseEnabled, enterDemoMode, refreshAuth } = useAuth();
  const [showPassword, setShowPassword] = useState(false);
  const [submitting, setSubmitting] = useState(false);

  const form = useForm<LoginValues>({
    resolver: zodResolver(loginSchema),
    defaultValues: {
      email: "",
      password: "",
    },
  });

  const getNextRedirect = (): string => {
    if (typeof window === "undefined") return "/dashboard";
    const nextParam = new URLSearchParams(window.location.search).get("next");
    if (nextParam && nextParam.startsWith("/") && !nextParam.startsWith("//")) {
      return nextParam;
    }
    return "/dashboard";
  };

  const onSubmit = async (values: LoginValues) => {
    const supabase = createSupabaseBrowserClient();

    if (!supabase || !isSupabaseEnabled) {
      enterDemoMode();
      toast.success("Signed in to Demo SOC Session", {
        description: `Demo preview as ${values.email}`,
      });
      router.push(getNextRedirect());
      return;
    }

    setSubmitting(true);
    const { data, error } = await supabase.auth.signInWithPassword({
      email: values.email.trim(),
      password: values.password,
    });
    setSubmitting(false);

    if (error) {
      toast.error("Authentication failed", {
        description: error.message,
      });
      return;
    }

    await refreshAuth();
    toast.success("Signed in via Supabase Auth", {
      description: `Authenticated as ${data.user?.email ?? values.email}`,
    });
    router.push(getNextRedirect());
  };

  const handleEnterDemo = () => {
    enterDemoMode();
    toast.info("Entered Demo Mode", {
      description: "Viewing synthetic SOC telemetry without live user session.",
    });
    router.push("/dashboard");
  };

  return (
    <AuthShell
      title="SOC Operator Sign In"
      subtitle="Access the CyberSentinel AI threat detection & forensics console"
    >
      <Card className="glass-panel">
        <CardContent className="pt-6">
          <form onSubmit={form.handleSubmit(onSubmit)} className="space-y-4">
            <div className="space-y-1.5">
              <label htmlFor="login-email" className="text-xs font-medium">
                Operator Email
              </label>
              <Input
                id="login-email"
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

            <div className="space-y-1.5">
              <div className="flex items-center justify-between">
                <label htmlFor="login-password" className="text-xs font-medium">
                  Password
                </label>
                <Link
                  href="/forgot-password"
                  className="text-primary text-xs hover:underline"
                >
                  Forgot password?
                </Link>
              </div>
              <div className="relative">
                <Input
                  id="login-password"
                  type={showPassword ? "text" : "password"}
                  placeholder="••••••••••••"
                  className="pr-10"
                  {...form.register("password")}
                />
                <button
                  type="button"
                  onClick={() => setShowPassword((prev) => !prev)}
                  aria-label={showPassword ? "Hide password" : "Show password"}
                  className="text-muted-foreground hover:text-foreground absolute inset-y-0 right-2.5 flex items-center"
                >
                  {showPassword ? (
                    <EyeOff className="size-4" />
                  ) : (
                    <Eye className="size-4" />
                  )}
                </button>
              </div>
              {form.formState.errors.password && (
                <p className="text-destructive text-xs">
                  {form.formState.errors.password.message}
                </p>
              )}
            </div>

            <div className="flex flex-col gap-2.5 pt-1">
              <Button
                type="submit"
                disabled={submitting}
                className="w-full bg-[#00D9FF] text-[#070B14] hover:bg-[#00D9FF]/90"
              >
                <LogIn className="size-4" />
                {submitting ? "Signing In..." : "Sign In to SOC Console"}
              </Button>
              <Button
                type="button"
                variant="outline"
                className="w-full"
                onClick={handleEnterDemo}
              >
                <FlaskConical className="size-4 text-amber-500" />
                Continue in Demo Mode
              </Button>
            </div>
          </form>

          <p className="text-muted-foreground mt-5 text-center text-xs">
            Need an analyst account?{" "}
            <Link href="/register" className="text-primary font-medium hover:underline">
              Register here
            </Link>
          </p>
        </CardContent>
      </Card>
    </AuthShell>
  );
}
