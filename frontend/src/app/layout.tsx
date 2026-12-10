import "@fontsource-variable/inter";
import "@fontsource-variable/jetbrains-mono";
import "@fontsource-variable/space-grotesk";
import "./globals.css";

import type { Metadata } from "next";
import type { ReactNode } from "react";

import { Providers } from "@/components/providers";

export const metadata: Metadata = {
  title: {
    default: "CyberSentinel AI — Detect. Investigate. Respond. Protect.",
    template: "%s | CyberSentinel AI",
  },
  description:
    "An Intelligent Cybersecurity Threat Detection, Incident Response and Digital Forensics Framework.",
};

export default function RootLayout({
  children,
}: Readonly<{
  children: ReactNode;
}>) {
  return (
    <html lang="en" className="h-full antialiased" suppressHydrationWarning>
      <body className="bg-background text-foreground flex min-h-full flex-col selection:bg-cyan-500/30">
        <Providers>{children}</Providers>
      </body>
    </html>
  );
}
