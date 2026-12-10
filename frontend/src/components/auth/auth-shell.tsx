"use client";

import Link from "next/link";
import type { ReactNode } from "react";
import { ArrowLeft, FlaskConical, ShieldCheck } from "lucide-react";

import { useAuth } from "@/components/auth/auth-context";
import { CyberSentinelLogo } from "@/components/brand/cybersentinel-logo";
import { CyberBackdrop } from "@/components/landing/cyber-backdrop";
import { ThemeToggle } from "@/components/theme-toggle";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";

interface AuthShellProps {
  title: string;
  subtitle: string;
  children: ReactNode;
}

export function AuthShell({ title, subtitle, children }: AuthShellProps) {
  const { isSupabaseEnabled } = useAuth();

  return (
    <div className="relative flex min-h-screen flex-col justify-between px-4 py-6 sm:px-6">
      <CyberBackdrop />

      <div className="mx-auto flex w-full max-w-5xl items-center justify-between">
        <Button variant="ghost" size="sm" asChild>
          <Link href="/">
            <ArrowLeft className="size-4" />
            Back to Home
          </Link>
        </Button>
        <ThemeToggle />
      </div>

      <main className="mx-auto my-8 w-full max-w-md space-y-5">
        <div className="flex flex-col items-center text-center">
          <CyberSentinelLogo size={44} showTagline />
          <h1 className="font-heading mt-5 text-2xl font-bold tracking-tight">{title}</h1>
          <p className="text-muted-foreground mt-1 text-sm">{subtitle}</p>
        </div>

        {isSupabaseEnabled ? (
          <div className="flex items-center justify-center gap-2 rounded-lg border border-emerald-500/30 bg-emerald-500/10 px-3 py-2 text-xs text-emerald-500">
            <ShieldCheck className="size-3.5 shrink-0" />
            <span>Supabase Auth Connected · Demo Mode also available</span>
            <Badge variant="success" className="font-mono text-[10px]">
              AUTH
            </Badge>
          </div>
        ) : (
          <div className="flex items-center justify-center gap-2 rounded-lg border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-xs text-amber-500">
            <FlaskConical className="size-3.5 shrink-0" />
            <span>Supabase env keys unset · Running in Demo Auth Mode</span>
            <Badge variant="warning" className="font-mono text-[10px]">
              DEMO
            </Badge>
          </div>
        )}

        {children}
      </main>

      <footer className="text-muted-foreground text-center font-mono text-[11px]">
        CyberSentinel AI · Zero-Trust SOC Access Portal
      </footer>
    </div>
  );
}
