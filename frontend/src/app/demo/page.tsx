import Link from "next/link";
import { ArrowRight } from "lucide-react";

import { DemoModeBanner } from "@/components/demo-mode-banner";
import { CyberBackdrop } from "@/components/landing/cyber-backdrop";
import { PublicFooter } from "@/components/landing/public-footer";
import { PublicNavbar } from "@/components/landing/public-navbar";
import { SystemHealthConsole } from "@/components/system-health-console";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";

export default function DemoPage() {
  return (
    <div className="relative flex min-h-screen flex-col">
      <CyberBackdrop />
      <PublicNavbar />

      <main className="mx-auto w-full max-w-6xl flex-1 space-y-6 px-4 py-10 sm:px-6 lg:px-8">
        <div className="flex flex-col justify-between gap-4 sm:flex-row sm:items-center">
          <div className="space-y-1">
            <Badge variant="default">Interactive Demo & Diagnostics</Badge>
            <h1 className="font-heading text-3xl font-bold tracking-tight">
              Live Backend Health & SOC Preview
            </h1>
            <p className="text-muted-foreground text-sm">
              Probes the real FastAPI `/api/v1/health` service while linking directly into
              the synthetic Phase 2 SOC dashboard.
            </p>
          </div>
          <Button asChild className="bg-[#00D9FF] text-[#070B14] hover:bg-[#00D9FF]/90">
            <Link href="/dashboard">
              Enter Full SOC Dashboard
              <ArrowRight className="size-4" />
            </Link>
          </Button>
        </div>

        <DemoModeBanner context="The module roadmap below comes directly from the FastAPI /api/v1/health response when the backend is running; full security metrics inside /dashboard use synthetic demonstration data." />

        <SystemHealthConsole />
      </main>

      <PublicFooter />
    </div>
  );
}
