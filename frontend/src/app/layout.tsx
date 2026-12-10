import type { Metadata } from "next";
import type { ReactNode } from "react";
import "./globals.css";

export const metadata: Metadata = {
  title: "CyberSentinel AI — Detect. Investigate. Respond. Protect.",
  description:
    "An Intelligent Cybersecurity Threat Detection, Incident Response and Digital Forensics Framework.",
};

export default function RootLayout({
  children,
}: Readonly<{
  children: ReactNode;
}>) {
  return (
    <html lang="en" className="h-full antialiased">
      <body className="bg-background text-foreground flex min-h-full flex-col selection:bg-cyan-500/30">
        {children}
      </body>
    </html>
  );
}
