import Link from "next/link";

import { CyberSentinelLogo } from "@/components/brand/cybersentinel-logo";
import { Badge } from "@/components/ui/badge";

export function PublicFooter() {
  return (
    <footer className="border-border bg-card/40 border-t">
      <div className="mx-auto grid max-w-7xl gap-8 px-4 py-12 sm:grid-cols-2 sm:px-6 lg:grid-cols-4 lg:px-8">
        <div className="space-y-3">
          <CyberSentinelLogo size={32} showTagline />
          <p className="text-muted-foreground text-xs leading-relaxed">
            An Intelligent Cybersecurity Threat Detection, Incident Response and Digital
            Forensics Framework.
          </p>
          <Badge variant="warning" className="font-mono text-[10px]">
            Phase 2 · Demo UI Mode
          </Badge>
        </div>

        <div>
          <h3 className="font-heading text-sm font-semibold">Platform</h3>
          <ul className="text-muted-foreground mt-3 space-y-2 text-xs">
            <li>
              <Link href="/demo" className="hover:text-foreground">
                Interactive Demo & Health Check
              </Link>
            </li>
            <li>
              <Link href="/dashboard" className="hover:text-foreground">
                SOC Overview Dashboard
              </Link>
            </li>
            <li>
              <Link href="/dashboard/ai-detection" className="hover:text-foreground">
                ML Anomaly Engine
              </Link>
            </li>
            <li>
              <Link href="/dashboard/forensics" className="hover:text-foreground">
                Digital Forensics & Evidence
              </Link>
            </li>
          </ul>
        </div>

        <div>
          <h3 className="font-heading text-sm font-semibold">Company</h3>
          <ul className="text-muted-foreground mt-3 space-y-2 text-xs">
            <li>
              <Link href="/about" className="hover:text-foreground">
                About CyberSentinel AI
              </Link>
            </li>
            <li>
              <Link href="/#architecture" className="hover:text-foreground">
                System Architecture
              </Link>
            </li>
            <li>
              <Link href="/#contact" className="hover:text-foreground">
                Contact & Enterprise Demo
              </Link>
            </li>
          </ul>
        </div>

        <div>
          <h3 className="font-heading text-sm font-semibold">Access</h3>
          <ul className="text-muted-foreground mt-3 space-y-2 text-xs">
            <li>
              <Link href="/login" className="hover:text-foreground">
                Sign In
              </Link>
            </li>
            <li>
              <Link href="/register" className="hover:text-foreground">
                Register Analyst
              </Link>
            </li>
            <li>
              <Link href="/forgot-password" className="hover:text-foreground">
                Password Recovery
              </Link>
            </li>
          </ul>
        </div>
      </div>
      <div className="border-border/70 text-muted-foreground border-t px-4 py-4 text-center font-mono text-[11px]">
        CyberSentinel AI · Phase 2 Complete Frontend · Synthetic demonstration data
        displayed for UI evaluation.
      </div>
    </footer>
  );
}
