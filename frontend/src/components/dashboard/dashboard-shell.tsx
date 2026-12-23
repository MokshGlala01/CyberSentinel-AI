"use client";

import type { ReactNode } from "react";
import { useState } from "react";

import { CommandPalette } from "@/components/dashboard/command-palette";
import { DashboardHeader } from "@/components/dashboard/dashboard-header";
import { DashboardSidebar } from "@/components/dashboard/dashboard-sidebar";
import { DemoModeBanner } from "@/components/demo-mode-banner";
import { RealtimeSocProvider } from "@/components/providers/realtime-soc-provider";
import { SidebarInset, SidebarProvider } from "@/components/ui/sidebar";

export function DashboardShell({ children }: { children: ReactNode }) {
  const [commandOpen, setCommandOpen] = useState(false);

  return (
    <RealtimeSocProvider>
      <SidebarProvider>
        <DashboardSidebar />
        <SidebarInset className="bg-background min-w-0 overflow-x-hidden">
          <DashboardHeader onOpenCommandPalette={() => setCommandOpen(true)} />
          <div className="mx-auto flex w-full max-w-[1600px] min-w-0 flex-1 flex-col gap-6 p-4 sm:p-6">
            <DemoModeBanner />
            {children}
          </div>
        </SidebarInset>
        <CommandPalette open={commandOpen} onOpenChange={setCommandOpen} />
      </SidebarProvider>
    </RealtimeSocProvider>
  );
}
