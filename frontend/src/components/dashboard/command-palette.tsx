"use client";

import { useRouter } from "next/navigation";
import { useEffect, useMemo, useState } from "react";
import { ArrowRight, Command, Moon, Search, ShieldAlert, Sun } from "lucide-react";
import { useTheme } from "next-themes";

import { Badge } from "@/components/ui/badge";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { MITRE_TECHNIQUES, RECENT_SECURITY_EVENTS } from "@/data/demo-soc-data";
import { DASHBOARD_NAV_ITEMS } from "@/lib/navigation";

interface CommandPaletteProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
}

export function CommandPalette({ open, onOpenChange }: CommandPaletteProps) {
  const router = useRouter();
  const [query, setQuery] = useState("");
  const { resolvedTheme, setTheme } = useTheme();

  useEffect(() => {
    const handleKeyDown = (event: KeyboardEvent) => {
      if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === "k") {
        event.preventDefault();
        onOpenChange(!open);
      }
    };
    window.addEventListener("keydown", handleKeyDown);
    return () => window.removeEventListener("keydown", handleKeyDown);
  }, [open, onOpenChange]);

  const normalized = query.trim().toLowerCase();

  const matchingRoutes = useMemo(() => {
    if (!normalized) return DASHBOARD_NAV_ITEMS.slice(0, 8);
    return DASHBOARD_NAV_ITEMS.filter(
      (item) =>
        item.title.toLowerCase().includes(normalized) ||
        item.description.toLowerCase().includes(normalized) ||
        item.group.toLowerCase().includes(normalized)
    );
  }, [normalized]);

  const matchingEvents = useMemo(() => {
    if (!normalized) return RECENT_SECURITY_EVENTS.slice(0, 3);
    return RECENT_SECURITY_EVENTS.filter(
      (evt) =>
        evt.id.toLowerCase().includes(normalized) ||
        evt.eventType.toLowerCase().includes(normalized) ||
        evt.host.toLowerCase().includes(normalized) ||
        evt.mitreId.toLowerCase().includes(normalized)
    ).slice(0, 4);
  }, [normalized]);

  const matchingMitre = useMemo(() => {
    if (!normalized) return [];
    return MITRE_TECHNIQUES.filter(
      (m) =>
        m.id.toLowerCase().includes(normalized) ||
        m.technique.toLowerCase().includes(normalized) ||
        m.tactic.toLowerCase().includes(normalized)
    );
  }, [normalized]);

  const navigateTo = (href: string) => {
    onOpenChange(false);
    setQuery("");
    router.push(href);
  };

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="max-w-xl gap-0 overflow-hidden p-0">
        <DialogHeader className="sr-only">
          <DialogTitle>Global Search & Command Palette</DialogTitle>
          <DialogDescription>
            Search dashboard routes, demo events, MITRE ATT&CK IDs, and quick actions.
          </DialogDescription>
        </DialogHeader>

        <div className="border-border flex items-center gap-2 border-b px-3 pr-11">
          <Search className="text-muted-foreground size-4 shrink-0" />
          <Input
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Search routes, MITRE IDs (T1110), hosts, or actions..."
            className="h-12 min-w-0 flex-1 border-0 bg-transparent px-0 shadow-none focus-visible:ring-0"
            autoFocus
          />
          <kbd className="border-border bg-muted text-muted-foreground hidden shrink-0 rounded border px-1.5 py-0.5 font-mono text-[10px] sm:inline-block">
            ESC
          </kbd>
        </div>

        <div className="max-h-96 space-y-4 overflow-y-auto p-3">
          {/* Quick Actions */}
          <div>
            <p className="text-muted-foreground px-2 pb-1.5 font-mono text-[10px] font-semibold tracking-wider uppercase">
              Quick Actions
            </p>
            <button
              type="button"
              onClick={() => {
                setTheme(resolvedTheme === "dark" ? "light" : "dark");
                onOpenChange(false);
              }}
              className="hover:bg-accent flex w-full items-center justify-between rounded-lg px-2.5 py-2 text-left text-sm"
            >
              <span className="flex items-center gap-2.5">
                {resolvedTheme === "dark" ? (
                  <Sun className="size-4 text-[#00D9FF]" />
                ) : (
                  <Moon className="size-4 text-[#6366F1]" />
                )}
                Toggle Dark / Light Theme
              </span>
              <span className="text-muted-foreground font-mono text-[10px]">Theme</span>
            </button>
          </div>

          {/* Navigation Routes */}
          <div>
            <p className="text-muted-foreground px-2 pb-1.5 font-mono text-[10px] font-semibold tracking-wider uppercase">
              SOC Console Pages ({matchingRoutes.length})
            </p>
            <div className="space-y-1">
              {matchingRoutes.map((item) => {
                const Icon = item.icon;
                return (
                  <button
                    key={item.href}
                    type="button"
                    onClick={() => navigateTo(item.href)}
                    className="hover:bg-accent flex w-full items-center justify-between rounded-lg px-2.5 py-2 text-left text-sm"
                  >
                    <span className="flex items-center gap-2.5">
                      <Icon className="text-primary size-4" />
                      <span>
                        <span className="font-medium">{item.title}</span>
                        <span className="text-muted-foreground ml-2 text-xs">
                          {item.group}
                        </span>
                      </span>
                    </span>
                    <ArrowRight className="text-muted-foreground size-3.5" />
                  </button>
                );
              })}
            </div>
          </div>

          {/* Demo Security Events */}
          {matchingEvents.length > 0 && (
            <div>
              <p className="text-muted-foreground px-2 pb-1.5 font-mono text-[10px] font-semibold tracking-wider uppercase">
                Demo Security Events
              </p>
              <div className="space-y-1">
                {matchingEvents.map((evt) => (
                  <button
                    key={evt.id}
                    type="button"
                    onClick={() => navigateTo("/dashboard/events")}
                    className="hover:bg-accent flex w-full items-center justify-between gap-2 rounded-lg px-2.5 py-2 text-left text-xs"
                  >
                    <span className="flex items-center gap-2 truncate">
                      <ShieldAlert className="size-3.5 shrink-0 text-amber-500" />
                      <span className="text-primary font-mono">{evt.id}</span>
                      <span className="truncate">{evt.eventType}</span>
                    </span>
                    <Badge variant="outline" className="font-mono text-[10px]">
                      {evt.mitreId}
                    </Badge>
                  </button>
                ))}
              </div>
            </div>
          )}

          {/* MITRE */}
          {matchingMitre.length > 0 && (
            <div>
              <p className="text-muted-foreground px-2 pb-1.5 font-mono text-[10px] font-semibold tracking-wider uppercase">
                MITRE ATT&CK
              </p>
              <div className="space-y-1">
                {matchingMitre.map((m) => (
                  <button
                    key={m.id}
                    type="button"
                    onClick={() => navigateTo("/dashboard/intelligence")}
                    className="hover:bg-accent flex w-full items-center justify-between rounded-lg px-2.5 py-2 text-left text-xs"
                  >
                    <span>
                      <span className="text-primary font-mono">{m.id}</span> ·{" "}
                      {m.technique}
                    </span>
                    <span className="text-muted-foreground">{m.tactic}</span>
                  </button>
                ))}
              </div>
            </div>
          )}

          {matchingRoutes.length === 0 &&
            matchingEvents.length === 0 &&
            matchingMitre.length === 0 && (
              <div className="text-muted-foreground flex flex-col items-center py-6 text-center text-xs">
                <Command className="mb-2 size-5" />
                No matching routes or demo records for &ldquo;{query}&rdquo;.
              </div>
            )}
        </div>
      </DialogContent>
    </Dialog>
  );
}
