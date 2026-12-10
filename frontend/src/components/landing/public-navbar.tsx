"use client";

import Link from "next/link";
import { useState } from "react";
import { Menu, Shield } from "lucide-react";

import { CyberSentinelLogo } from "@/components/brand/cybersentinel-logo";
import { ThemeToggle } from "@/components/theme-toggle";
import { Button } from "@/components/ui/button";
import {
  Sheet,
  SheetContent,
  SheetDescription,
  SheetHeader,
  SheetTitle,
  SheetTrigger,
} from "@/components/ui/sheet";
import { PUBLIC_NAV_LINKS } from "@/lib/navigation";

export function PublicNavbar() {
  const [open, setOpen] = useState(false);

  return (
    <header className="border-border/70 bg-background/80 sticky top-0 z-40 border-b backdrop-blur-xl">
      <div className="mx-auto flex h-16 max-w-7xl items-center justify-between px-4 sm:px-6 lg:px-8">
        <CyberSentinelLogo href="/" size={34} />

        <nav
          aria-label="Primary Navigation"
          className="hidden items-center gap-6 md:flex"
        >
          {PUBLIC_NAV_LINKS.map((item) => (
            <Link
              key={item.href}
              href={item.href}
              className="text-muted-foreground hover:text-foreground text-sm font-medium transition-colors"
            >
              {item.label}
            </Link>
          ))}
        </nav>

        <div className="hidden items-center gap-2.5 md:flex">
          <ThemeToggle />
          <Button variant="ghost" size="sm" asChild>
            <Link href="/login">Sign In</Link>
          </Button>
          <Button
            size="sm"
            asChild
            className="bg-[#00D9FF] text-[#070B14] hover:bg-[#00D9FF]/90"
          >
            <Link href="/dashboard">
              <Shield className="size-4" />
              Open SOC Console
            </Link>
          </Button>
        </div>

        {/* Mobile Nav */}
        <div className="flex items-center gap-2 md:hidden">
          <ThemeToggle />
          <Sheet open={open} onOpenChange={setOpen}>
            <SheetTrigger asChild>
              <Button variant="outline" size="icon-sm" aria-label="Open menu">
                <Menu className="size-4" />
              </Button>
            </SheetTrigger>
            <SheetContent side="right" className="w-72">
              <SheetHeader>
                <SheetTitle>CyberSentinel AI</SheetTitle>
                <SheetDescription>
                  Detect. Investigate. Respond. Protect.
                </SheetDescription>
              </SheetHeader>
              <div className="mt-6 flex flex-col gap-3">
                {PUBLIC_NAV_LINKS.map((item) => (
                  <Link
                    key={item.href}
                    href={item.href}
                    onClick={() => setOpen(false)}
                    className="text-muted-foreground hover:bg-accent hover:text-foreground rounded-lg px-3 py-2 text-sm font-medium"
                  >
                    {item.label}
                  </Link>
                ))}
                <div className="border-border my-2 border-t" />
                <Button variant="outline" asChild onClick={() => setOpen(false)}>
                  <Link href="/login">Sign In</Link>
                </Button>
                <Button variant="outline" asChild onClick={() => setOpen(false)}>
                  <Link href="/register">Create Account</Link>
                </Button>
                <Button
                  asChild
                  onClick={() => setOpen(false)}
                  className="bg-[#00D9FF] text-[#070B14] hover:bg-[#00D9FF]/90"
                >
                  <Link href="/dashboard">Open SOC Console</Link>
                </Button>
              </div>
            </SheetContent>
          </Sheet>
        </div>
      </div>
    </header>
  );
}
