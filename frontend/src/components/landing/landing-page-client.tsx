"use client";

import Link from "next/link";
import { useState } from "react";
import { zodResolver } from "@hookform/resolvers/zod";
import {
  Activity,
  ArrowRight,
  BrainCircuit,
  CheckCircle2,
  Database,
  FileSearch,
  Lock,
  Network,
  Radar,
  Send,
  ShieldAlert,
  Sparkles,
  Terminal,
  Workflow,
} from "lucide-react";
import { motion } from "motion/react";
import { useForm } from "react-hook-form";
import { toast } from "sonner";
import { z } from "zod";

import { AnimatedCounter } from "@/components/animated-counter";
import { DemoModeBanner } from "@/components/demo-mode-banner";
import { CyberBackdrop } from "@/components/landing/cyber-backdrop";
import { PublicFooter } from "@/components/landing/public-footer";
import { PublicNavbar } from "@/components/landing/public-navbar";
import { SecurityGlobeWidget } from "@/components/landing/security-globe-wrapper";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import { Input } from "@/components/ui/input";

const HERO_SCENARIOS = [
  {
    id: "brute-force",
    label: "SSH Brute Force",
    mitre: "T1110.001",
    source: "Wazuh + ML Engine",
    score: "0.94",
    action: "n8n Active Response Drop",
    log: "[WAZUH-5712] src=185.220.101.44 dst=prod-auth-01 -> ML anomaly=0.94 -> IP quarantined in 1.4s",
  },
  {
    id: "sqli-edge",
    label: "SQLi Edge Exploit",
    mitre: "T1190",
    source: "Snort NIDS + ZAP",
    score: "0.92",
    action: "WAF Rule & PCAP Capture",
    log: "[SNORT-2019401] {TCP} 91.214.124.71 -> 10.10.2.15:443 -> SQLi Union blocked + EVD-402 hashed",
  },
  {
    id: "powershell",
    label: "Macro Dropper",
    mitre: "T1059.001",
    source: "Wazuh EDR",
    score: "0.96",
    action: "Host Isolated & Memory Dump",
    log: "[EDR-92032] WINWORD.EXE -> powershell -enc -> fin-ws-019 isolated + SHA256 custody recorded",
  },
];

const FEATURE_CARDS = [
  {
    icon: ShieldAlert,
    title: "Unified SIEM & NIDS Detection",
    description:
      "Correlates Wazuh host telemetry and Snort network intrusion alerts into one prioritized analyst triage queue.",
    badge: "Wazuh + Snort",
  },
  {
    icon: BrainCircuit,
    title: "Scikit-learn Anomaly Engine",
    description:
      "Scores traffic bursts, authentication anomalies, and lateral movement using IsolationForest and Pandas pipelines.",
    badge: "ML Scoring",
  },
  {
    icon: Radar,
    title: "Active Recon & DAST Scanning",
    description:
      "Orchestrates Nmap service discovery and OWASP ZAP web vulnerability scans with target allowlisting.",
    badge: "Nmap + ZAP",
  },
  {
    icon: Workflow,
    title: "n8n SOAR Automation",
    description:
      "Executes repeatable containment playbooks—blocking malicious IPs, isolating hosts, and escalating tickets.",
    badge: "n8n Playbooks",
  },
  {
    icon: FileSearch,
    title: "Digital Forensics & Custody",
    description:
      "Preserves PCAPs, memory dumps, and log bundles with SHA-256 verification and immutable custody timelines.",
    badge: "Chain of Custody",
  },
  {
    icon: Lock,
    title: "Zero-Trust RBAC & Audit Trail",
    description:
      "Enforces Supabase Auth role boundaries across Admins, SOC Analysts, Incident Responders, and Viewers.",
    badge: "Supabase RLS",
  },
];

const ARCHITECTURE_LAYERS = [
  {
    layer: "Presentation Layer",
    tech: "Next.js · React · TypeScript · Tailwind · Shadcn UI · Motion · Recharts",
    detail:
      "Responsive SOC console, 3D threat globe, command palette, and real-time charts.",
  },
  {
    layer: "Orchestration API",
    tech: "Python 3.12 · FastAPI · Pydantic v2 · SQLAlchemy 2.x",
    detail:
      "Modular REST services, CORS & JWT verification, and normalized telemetry ingestion.",
  },
  {
    layer: "Intelligence & Persistence",
    tech: "Supabase PostgreSQL · Scikit-learn · Pandas · NumPy",
    detail: "Row-Level Security data store paired with anomaly detection pipelines.",
  },
  {
    layer: "Sensors & SOAR Lab",
    tech: "Wazuh · Snort · Nmap · OWASP ZAP · n8n",
    detail:
      "Containerized security tools feeding alerts and executing containment playbooks.",
  },
];

const contactSchema = z.object({
  name: z.string().min(2, "Enter your full name"),
  email: z.string().email("Enter a valid work email"),
  organization: z.string().min(2, "Enter your organization name"),
  message: z.string().min(10, "Include at least 10 characters about your SOC needs"),
});

type ContactFormValues = z.infer<typeof contactSchema>;

export function LandingPageClient() {
  const [selectedScenario, setSelectedScenario] = useState(HERO_SCENARIOS[0]);

  const form = useForm<ContactFormValues>({
    resolver: zodResolver(contactSchema),
    defaultValues: {
      name: "",
      email: "",
      organization: "",
      message: "",
    },
  });

  const handleContactSubmit = (values: ContactFormValues) => {
    toast.success("Demo request recorded (Phase 2 Frontend Demo)", {
      description: `Thank you, ${values.name}. No external email was sent in Demo Mode.`,
    });
    form.reset();
  };

  return (
    <div className="relative flex min-h-screen flex-col">
      <CyberBackdrop />
      <PublicNavbar />

      <main className="flex-1">
        {/* Hero Section */}
        <section className="mx-auto max-w-7xl px-4 pt-12 pb-16 sm:px-6 lg:px-8 lg:pt-20">
          <div className="mb-8">
            <DemoModeBanner context="Landing page metrics and interactive scenario previews represent simulated demonstration scenarios for Phase 2 UI verification." />
          </div>

          <div className="grid items-center gap-10 lg:grid-cols-12">
            <motion.div
              initial={{ opacity: 0, y: 18 }}
              animate={{ opacity: 1, y: 0 }}
              transition={{ duration: 0.45 }}
              className="space-y-6 lg:col-span-7"
            >
              <div className="inline-flex flex-wrap items-center gap-2 rounded-full border border-[#00D9FF]/30 bg-[#00D9FF]/10 px-3.5 py-1">
                <Sparkles className="size-3.5 text-[#00D9FF]" />
                <span className="font-mono text-xs font-medium text-[#00D9FF]">
                  DETECT · INVESTIGATE · RESPOND · PROTECT
                </span>
              </div>

              <h1 className="font-heading text-4xl leading-tight font-bold tracking-tight sm:text-5xl lg:text-6xl">
                Autonomous{" "}
                <span className="bg-gradient-to-r from-[#00D9FF] to-[#6366F1] bg-clip-text text-transparent">
                  Cyber Defense
                </span>{" "}
                & Digital Forensics
              </h1>

              <p className="text-muted-foreground max-w-2xl text-base leading-relaxed sm:text-lg">
                CyberSentinel AI unifies Wazuh host telemetry, Snort network intrusion
                detection, Scikit-learn anomaly scoring, Nmap & OWASP ZAP scanning, and
                n8n automated incident response in one enterprise SOC command console.
              </p>

              <div className="flex flex-wrap items-center gap-3">
                <Button
                  size="lg"
                  asChild
                  className="bg-[#00D9FF] font-semibold text-[#070B14] hover:bg-[#00D9FF]/90"
                >
                  <Link href="/dashboard">
                    Launch SOC Dashboard
                    <ArrowRight className="size-4" />
                  </Link>
                </Button>
                <Button size="lg" variant="outline" asChild>
                  <Link href="/demo">
                    <Activity className="size-4 text-[#00D9FF]" />
                    Interactive Demo & API Health
                  </Link>
                </Button>
              </div>

              {/* Interactive Threat Scenario Switcher */}
              <Card className="glass-panel border-border/80">
                <CardHeader className="pb-2">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <CardTitle className="flex items-center gap-2 text-sm">
                      <Terminal className="size-4 text-[#00D9FF]" />
                      Interactive Detection Pipeline Simulator (Demo)
                    </CardTitle>
                    <Badge variant="purple" className="font-mono text-[10px]">
                      {selectedScenario.mitre}
                    </Badge>
                  </div>
                </CardHeader>
                <CardContent className="space-y-3">
                  <div className="flex flex-wrap gap-2">
                    {HERO_SCENARIOS.map((item) => (
                      <Button
                        key={item.id}
                        type="button"
                        size="xs"
                        variant={selectedScenario.id === item.id ? "default" : "outline"}
                        onClick={() => setSelectedScenario(item)}
                      >
                        {item.label}
                      </Button>
                    ))}
                  </div>
                  <div className="border-border bg-background/90 rounded-lg border p-3 font-mono text-xs text-[#00D9FF]">
                    {selectedScenario.log}
                  </div>
                  <div className="text-muted-foreground flex flex-wrap items-center justify-between gap-2 text-xs">
                    <span>Source: {selectedScenario.source}</span>
                    <span>ML Score: {selectedScenario.score}</span>
                    <span className="text-emerald-500">
                      Response: {selectedScenario.action}
                    </span>
                  </div>
                </CardContent>
              </Card>
            </motion.div>

            {/* Right Column: 3D Security Globe + Live KPI Strip */}
            <motion.div
              initial={{ opacity: 0, scale: 0.97 }}
              animate={{ opacity: 1, scale: 1 }}
              transition={{ duration: 0.5, delay: 0.1 }}
              className="space-y-4 lg:col-span-5"
            >
              <SecurityGlobeWidget />

              <div className="grid grid-cols-3 gap-3">
                <Card className="glass-panel p-4">
                  <p className="text-muted-foreground text-[11px]">Demo Events / 24h</p>
                  <p className="font-heading mt-1 text-xl font-bold text-[#00D9FF]">
                    <AnimatedCounter value={148920} />
                  </p>
                </Card>
                <Card className="glass-panel p-4">
                  <p className="text-muted-foreground text-[11px]">Mean SOAR Time</p>
                  <p className="font-heading mt-1 text-xl font-bold text-emerald-500">
                    <AnimatedCounter value={1.4} decimals={1} suffix="s" />
                  </p>
                </Card>
                <Card className="glass-panel p-4">
                  <p className="text-muted-foreground text-[11px]">Posture Score</p>
                  <p className="font-heading mt-1 text-xl font-bold text-[#6366F1]">
                    <AnimatedCounter value={89} suffix="/100" />
                  </p>
                </Card>
              </div>
            </motion.div>
          </div>
        </section>

        {/* Platform Features */}
        <section
          id="features"
          className="border-border/70 bg-card/30 border-t py-16 sm:py-20"
        >
          <div className="mx-auto max-w-7xl px-4 sm:px-6 lg:px-8">
            <div className="max-w-2xl space-y-2">
              <Badge variant="default">Platform Capabilities</Badge>
              <h2 className="font-heading text-3xl font-bold tracking-tight sm:text-4xl">
                End-to-End Threat Lifecycle Coverage
              </h2>
              <p className="text-muted-foreground text-sm sm:text-base">
                Built for security operations teams needing rapid triage, ML-assisted
                anomaly scoring, and verifiable forensic chain of custody.
              </p>
            </div>

            <div className="mt-10 grid gap-5 sm:grid-cols-2 lg:grid-cols-3">
              {FEATURE_CARDS.map((feature, index) => {
                const Icon = feature.icon;
                return (
                  <motion.div
                    key={feature.title}
                    initial={{ opacity: 0, y: 14 }}
                    whileInView={{ opacity: 1, y: 0 }}
                    viewport={{ once: true, amount: 0.2 }}
                    transition={{ duration: 0.35, delay: index * 0.04 }}
                  >
                    <Card className="glass-panel h-full transition-colors hover:border-[#00D9FF]/50">
                      <CardHeader>
                        <div className="flex items-center justify-between">
                          <div className="flex size-10 items-center justify-center rounded-lg border border-[#00D9FF]/30 bg-[#00D9FF]/10 text-[#00D9FF]">
                            <Icon className="size-5" />
                          </div>
                          <Badge variant="secondary" className="font-mono text-[10px]">
                            {feature.badge}
                          </Badge>
                        </div>
                        <CardTitle className="mt-3 text-base">{feature.title}</CardTitle>
                        <CardDescription className="text-xs leading-relaxed">
                          {feature.description}
                        </CardDescription>
                      </CardHeader>
                    </Card>
                  </motion.div>
                );
              })}
            </div>
          </div>
        </section>

        {/* Architecture & Technology Stack */}
        <section id="architecture" className="py-16 sm:py-20">
          <div className="mx-auto max-w-7xl px-4 sm:px-6 lg:px-8">
            <div className="grid gap-10 lg:grid-cols-12">
              <div className="space-y-4 lg:col-span-5">
                <Badge variant="purple">Modular Architecture</Badge>
                <h2 className="font-heading text-3xl font-bold tracking-tight sm:text-4xl">
                  Engineered for Scale & Security Isolation
                </h2>
                <p className="text-muted-foreground text-sm leading-relaxed sm:text-base">
                  Every layer separates presentation, API orchestration, database
                  row-level security, ML inference, and sandboxed offensive/defensive
                  sensors.
                </p>
                <ul className="text-muted-foreground space-y-2.5 pt-2 text-sm">
                  <li className="flex items-center gap-2">
                    <CheckCircle2 className="size-4 text-emerald-500" />
                    Strict secret isolation via environment boundaries & RLS
                  </li>
                  <li className="flex items-center gap-2">
                    <CheckCircle2 className="size-4 text-emerald-500" />
                    Versioned FastAPI endpoints (`/api/v1/*`) with Pydantic v2
                  </li>
                  <li className="flex items-center gap-2">
                    <CheckCircle2 className="size-4 text-emerald-500" />
                    Dockerized microservices with reproducible lockfiles
                  </li>
                </ul>
              </div>

              <div className="grid gap-4 sm:grid-cols-2 lg:col-span-7">
                {ARCHITECTURE_LAYERS.map((item, idx) => (
                  <Card key={item.layer} className="glass-panel">
                    <CardHeader className="pb-2">
                      <div className="flex items-center justify-between">
                        <span className="font-mono text-xs text-[#00D9FF]">
                          0{idx + 1}
                        </span>
                        <Database className="size-4 text-[#6366F1]" />
                      </div>
                      <CardTitle className="text-base">{item.layer}</CardTitle>
                    </CardHeader>
                    <CardContent className="space-y-2">
                      <p className="text-primary font-mono text-xs">{item.tech}</p>
                      <p className="text-muted-foreground text-xs">{item.detail}</p>
                    </CardContent>
                  </Card>
                ))}
              </div>
            </div>
          </div>
        </section>

        {/* About & Contact Section */}
        <section
          id="contact"
          className="border-border/70 bg-card/30 border-t py-16 sm:py-20"
        >
          <div className="mx-auto grid max-w-7xl gap-10 px-4 sm:px-6 lg:grid-cols-12 lg:px-8">
            <div className="space-y-4 lg:col-span-5">
              <Badge variant="default">About & Contact</Badge>
              <h2 className="font-heading text-3xl font-bold tracking-tight">
                Built for Next-Gen SOC Teams
              </h2>
              <p className="text-muted-foreground text-sm leading-relaxed">
                CyberSentinel AI bridges open-source security telemetry (Wazuh, Snort,
                Nmap, OWASP ZAP) with modern AI anomaly detection and SOAR playbooks so
                analysts spend less time triaging noise and more time neutralizing real
                threats.
              </p>
              <div className="flex flex-wrap gap-3 pt-2">
                <Button variant="outline" asChild>
                  <Link href="/about">Read Full Mission & Roadmap</Link>
                </Button>
                <Button variant="ghost" asChild>
                  <Link href="/dashboard">
                    Explore Demo Console
                    <Network className="size-4" />
                  </Link>
                </Button>
              </div>
            </div>

            <Card className="glass-panel lg:col-span-7">
              <CardHeader>
                <CardTitle>Request Deployment Briefing</CardTitle>
                <CardDescription>
                  Phase 2 Frontend Demo Form — validates locally and confirms via toast
                  without transmitting data externally.
                </CardDescription>
              </CardHeader>
              <CardContent>
                <form
                  onSubmit={form.handleSubmit(handleContactSubmit)}
                  className="grid gap-4 sm:grid-cols-2"
                >
                  <div className="space-y-1.5">
                    <label htmlFor="contact-name" className="text-xs font-medium">
                      Full Name
                    </label>
                    <Input
                      id="contact-name"
                      placeholder="Aarav Sharma"
                      {...form.register("name")}
                    />
                    {form.formState.errors.name && (
                      <p className="text-destructive text-xs">
                        {form.formState.errors.name.message}
                      </p>
                    )}
                  </div>

                  <div className="space-y-1.5">
                    <label htmlFor="contact-email" className="text-xs font-medium">
                      Work Email
                    </label>
                    <Input
                      id="contact-email"
                      type="email"
                      placeholder="soc@organization.com"
                      {...form.register("email")}
                    />
                    {form.formState.errors.email && (
                      <p className="text-destructive text-xs">
                        {form.formState.errors.email.message}
                      </p>
                    )}
                  </div>

                  <div className="space-y-1.5 sm:col-span-2">
                    <label htmlFor="contact-org" className="text-xs font-medium">
                      Organization
                    </label>
                    <Input
                      id="contact-org"
                      placeholder="Sentinel Defense Labs"
                      {...form.register("organization")}
                    />
                    {form.formState.errors.organization && (
                      <p className="text-destructive text-xs">
                        {form.formState.errors.organization.message}
                      </p>
                    )}
                  </div>

                  <div className="space-y-1.5 sm:col-span-2">
                    <label htmlFor="contact-msg" className="text-xs font-medium">
                      Security Objectives
                    </label>
                    <textarea
                      id="contact-msg"
                      rows={3}
                      placeholder="Describe your endpoint scale, SIEM sensors, or SOAR automation goals..."
                      className="border-input bg-background focus-visible:border-ring focus-visible:ring-ring/50 w-full rounded-md border px-3 py-2 text-sm outline-none focus-visible:ring-[3px]"
                      {...form.register("message")}
                    />
                    {form.formState.errors.message && (
                      <p className="text-destructive text-xs">
                        {form.formState.errors.message.message}
                      </p>
                    )}
                  </div>

                  <div className="sm:col-span-2">
                    <Button
                      type="submit"
                      className="bg-[#00D9FF] text-[#070B14] hover:bg-[#00D9FF]/90"
                    >
                      <Send className="size-4" />
                      Submit Inquiry (Demo)
                    </Button>
                  </div>
                </form>
              </CardContent>
            </Card>
          </div>
        </section>
      </main>

      <PublicFooter />
    </div>
  );
}
