"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import { FlaskConical, ShieldCheck } from "lucide-react";

import { useAuth } from "@/components/auth/auth-context";
import { CyberSentinelLogo } from "@/components/brand/cybersentinel-logo";
import { Badge } from "@/components/ui/badge";
import {
  Sidebar,
  SidebarContent,
  SidebarFooter,
  SidebarGroup,
  SidebarGroupContent,
  SidebarGroupLabel,
  SidebarHeader,
  SidebarMenu,
  SidebarMenuBadge,
  SidebarMenuButton,
  SidebarMenuItem,
  SidebarRail,
} from "@/components/ui/sidebar";
import { DASHBOARD_NAV_ITEMS, NAV_GROUPS } from "@/lib/navigation";

export function DashboardSidebar() {
  const pathname = usePathname();
  const { user, isDemoMode, activeRole, memberships, activeOrgId } = useAuth();
  const activeOrg = memberships.find((m) => m.organization_id === activeOrgId);

  return (
    <Sidebar collapsible="icon" variant="sidebar">
      <SidebarHeader className="border-sidebar-border border-b py-3">
        <div className="flex items-center justify-between px-1">
          <CyberSentinelLogo
            href="/dashboard"
            size={30}
            showWordmark={true}
            className="group-data-[collapsible=icon]:[&>span:last-child]:hidden"
          />
        </div>
      </SidebarHeader>

      <SidebarContent>
        <nav aria-label="SOC Dashboard Navigation">
          {NAV_GROUPS.map((group) => {
            const items = DASHBOARD_NAV_ITEMS.filter((item) => item.group === group);
            return (
              <SidebarGroup key={group}>
                <SidebarGroupLabel className="font-mono text-[10px] tracking-wider uppercase">
                  {group}
                </SidebarGroupLabel>
                <SidebarGroupContent>
                  <SidebarMenu>
                    {items.map((item) => {
                      const Icon = item.icon;
                      const isActive =
                        pathname === item.href ||
                        (item.href !== "/dashboard" &&
                          pathname.startsWith(`${item.href}/`));
                      return (
                        <SidebarMenuItem key={item.href}>
                          <SidebarMenuButton
                            asChild
                            isActive={isActive}
                            tooltip={item.title}
                          >
                            <Link href={item.href}>
                              <Icon />
                              <span>{item.title}</span>
                            </Link>
                          </SidebarMenuButton>
                          {item.badge && (
                            <SidebarMenuBadge className="font-mono text-[10px]">
                              {item.badge}
                            </SidebarMenuBadge>
                          )}
                        </SidebarMenuItem>
                      );
                    })}
                  </SidebarMenu>
                </SidebarGroupContent>
              </SidebarGroup>
            );
          })}
        </nav>
      </SidebarContent>

      <SidebarFooter className="border-sidebar-border border-t p-3 group-data-[collapsible=icon]:hidden">
        {user && !isDemoMode ? (
          activeOrg ? (
            <div className="flex items-center justify-between gap-2 rounded-lg border border-emerald-500/30 bg-emerald-500/10 px-2.5 py-2">
              <div className="flex min-w-0 items-center gap-2 text-xs text-emerald-500">
                <ShieldCheck className="size-3.5 shrink-0" />
                <span className="truncate font-medium">
                  {activeOrg.organization_name}
                </span>
              </div>
              <Badge variant="success" className="font-mono text-[10px] uppercase">
                {activeRole ?? "auth"}
              </Badge>
            </div>
          ) : (
            <Link
              href="/dashboard/onboarding"
              className="flex items-center justify-between gap-2 rounded-lg border border-amber-500/30 bg-amber-500/10 px-2.5 py-2 transition-colors hover:bg-amber-500/15"
            >
              <div className="flex min-w-0 items-center gap-2 text-xs text-amber-500">
                <ShieldCheck className="size-3.5 shrink-0" />
                <span className="truncate font-medium">Auth Active</span>
              </div>
              <Badge variant="warning" className="font-mono text-[10px] uppercase">
                Org Setup
              </Badge>
            </Link>
          )
        ) : (
          <div className="flex items-center justify-between rounded-lg border border-amber-500/30 bg-amber-500/10 px-2.5 py-2">
            <div className="flex items-center gap-2 text-xs text-amber-500">
              <FlaskConical className="size-3.5 shrink-0" />
              <span className="font-medium">Demo Mode</span>
            </div>
            <Badge variant="warning" className="font-mono text-[10px]">
              Isolated
            </Badge>
          </div>
        )}
      </SidebarFooter>

      <SidebarRail />
    </Sidebar>
  );
}
