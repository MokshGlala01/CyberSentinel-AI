import Link from "next/link";
import { Cpu, Lock, Radar, ShieldCheck, Workflow } from "lucide-react";

import { CyberBackdrop } from "@/components/landing/cyber-backdrop";
import { PublicFooter } from "@/components/landing/public-footer";
import { PublicNavbar } from "@/components/landing/public-navbar";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";

const PILLARS = [
  {
    icon: Radar,
    title: "Detect",
    text: "Continuously ingest host and network telemetry from Wazuh, Snort, Nmap, and OWASP ZAP.",
  },
  {
    icon: Cpu,
    title: "Investigate",
    text: "Correlate alerts with Scikit-learn anomaly scores, MITRE ATT&CK tactics, and timeline forensics.",
  },
  {
    icon: Workflow,
    title: "Respond",
    text: "Trigger deterministic n8n SOAR playbooks to isolate endpoints and block malicious IPs.",
  },
  {
    icon: Lock,
    title: "Protect",
    text: "Enforce least-privilege RBAC and maintain SHA-256 chain-of-custody evidence logs.",
  },
];

export default function AboutPage() {
  return (
    <div className="relative flex min-h-screen flex-col">
      <CyberBackdrop />
      <PublicNavbar />

      <main className="mx-auto w-full max-w-6xl flex-1 space-y-12 px-4 py-14 sm:px-6 lg:px-8">
        <section className="max-w-3xl space-y-4">
          <Badge variant="default">About CyberSentinel AI</Badge>
          <h1 className="font-heading text-4xl font-bold tracking-tight sm:text-5xl">
            Intelligent Threat Detection & Digital Forensics Platform
          </h1>
          <p className="text-muted-foreground text-base leading-relaxed sm:text-lg">
            CyberSentinel AI is architected as a transparent, modular cybersecurity
            operations framework combining open-source security sensors, machine learning
            anomaly detection, automated SOAR workflows, and verifiable forensic evidence
            management.
          </p>
          <div className="flex flex-wrap gap-3 pt-2">
            <Button asChild className="bg-[#00D9FF] text-[#070B14] hover:bg-[#00D9FF]/90">
              <Link href="/dashboard">Open SOC Dashboard</Link>
            </Button>
            <Button variant="outline" asChild>
              <Link href="/demo">Inspect Live API Health</Link>
            </Button>
          </div>
        </section>

        <section className="grid gap-5 sm:grid-cols-2 lg:grid-cols-4">
          {PILLARS.map((pillar) => {
            const Icon = pillar.icon;
            return (
              <Card key={pillar.title} className="glass-panel">
                <CardHeader>
                  <div className="flex size-10 items-center justify-center rounded-lg border border-[#00D9FF]/30 bg-[#00D9FF]/10 text-[#00D9FF]">
                    <Icon className="size-5" />
                  </div>
                  <CardTitle className="mt-3">{pillar.title}</CardTitle>
                  <CardDescription>{pillar.text}</CardDescription>
                </CardHeader>
              </Card>
            );
          })}
        </section>

        <Card className="glass-panel">
          <CardHeader>
            <div className="flex items-center gap-2">
              <ShieldCheck className="size-5 text-emerald-500" />
              <CardTitle>Phased Delivery Roadmap</CardTitle>
            </div>
            <CardDescription>
              Transparent engineering milestones from foundation to production SOAR
            </CardDescription>
          </CardHeader>
          <CardContent className="grid gap-4 sm:grid-cols-2">
            <div className="border-border bg-background/70 rounded-lg border p-4">
              <Badge variant="success">Phase 1 · Complete</Badge>
              <p className="mt-2 font-medium">Monorepo, FastAPI & Next.js Foundation</p>
              <p className="text-muted-foreground mt-1 text-xs">
                Modular backend `/api/v1/health`, Dockerfiles, lockfiles, and architecture
                documentation.
              </p>
            </div>
            <div className="border-border bg-background/70 rounded-lg border p-4">
              <Badge variant="default">Phase 2 · Active</Badge>
              <p className="mt-2 font-medium">Complete Enterprise Frontend & SOC UI</p>
              <p className="text-muted-foreground mt-1 text-xs">
                Landing experience, auth flows, collapsible 25-route SOC console, Recharts
                visualizations, and Demo Mode telemetry.
              </p>
            </div>
            <div className="border-border bg-background/70 rounded-lg border p-4">
              <Badge variant="secondary">Phase 3 · Planned</Badge>
              <p className="mt-2 font-medium">
                Supabase DB, Auth, ML & Security Integrations
              </p>
              <p className="text-muted-foreground mt-1 text-xs">
                Live PostgreSQL persistence, JWT RBAC enforcement, Scikit-learn inference,
                and Wazuh/Snort/Nmap/ZAP connectors.
              </p>
            </div>
            <div className="border-border bg-background/70 rounded-lg border p-4">
              <Badge variant="secondary">Phase 4 · Planned</Badge>
              <p className="mt-2 font-medium">n8n SOAR Playbooks & Forensics Vault</p>
              <p className="text-muted-foreground mt-1 text-xs">
                Automated incident response workflows, artifact storage, and production
                hardening.
              </p>
            </div>
          </CardContent>
        </Card>
      </main>

      <PublicFooter />
    </div>
  );
}
