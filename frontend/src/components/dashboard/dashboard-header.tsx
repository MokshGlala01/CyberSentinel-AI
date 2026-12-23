"use client";

import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";
import { useEffect, useState } from "react";
import {
  Activity,
  Bell,
  Building2,
  CheckCheck,
  FlaskConical,
  LogOut,
  Radio,
  Search,
  Settings,
  Shield,
  User,
  Users,
} from "lucide-react";
import { toast } from "sonner";

import { useAuth } from "@/components/auth/auth-context";
import { ThemeToggle } from "@/components/theme-toggle";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import { SidebarTrigger } from "@/components/ui/sidebar";
import { useRealtimeSoc } from "@/hooks/use-realtime-soc";
import {
  fetchNotificationsApi,
  markNotificationReadApi,
  probeBackendHealth,
  type NotificationRecord,
} from "@/lib/api";
import { DASHBOARD_NAV_ITEMS } from "@/lib/navigation";

interface DashboardHeaderProps {
  onOpenCommandPalette: () => void;
}

const DEMO_NOTIFICATIONS = [
  {
    id: "N-1",
    title: "Critical SSH Brute Force Detected (Demo)",
    detail: "prod-auth-01 · ML Score 0.94 · 4m ago",
  },
  {
    id: "N-2",
    title: "Endpoint fin-ws-019 Isolated (Demo)",
    detail: "n8n SOAR Playbook PB-02 executed · 12m ago",
  },
  {
    id: "N-3",
    title: "OWASP ZAP Baseline Scan Complete (Demo)",
    detail: "portal-staging · 6 findings recorded",
  },
];

export function DashboardHeader({ onOpenCommandPalette }: DashboardHeaderProps) {
  const pathname = usePathname();
  const router = useRouter();
  const {
    user,
    accessToken,
    isDemoMode,
    displayName,
    displayEmail,
    activeRole,
    memberships,
    activeOrgId,
    switchOrganization,
    signOut,
  } = useAuth();
  const realtime = useRealtimeSoc();
  const [liveNotifications, setLiveNotifications] = useState<NotificationRecord[] | null>(
    null
  );
  const [unreadCount, setUnreadCount] = useState(DEMO_NOTIFICATIONS.length);
  const [apiStatus, setApiStatus] = useState<
    "checking" | "online" | "degraded" | "offline"
  >("checking");
  const [apiTitle, setApiTitle] = useState("Checking backend health endpoint...");

  useEffect(() => {
    let active = true;
    void probeBackendHealth().then((result) => {
      if (!active) return;
      if (!result.ok) {
        setApiStatus("offline");
        setApiTitle(
          `Unreachable: ${result.endpointUrl} (${result.error ?? "Network/CORS error"})`
        );
      } else if (
        result.data?.status === "degraded" ||
        result.data?.checks.database === "unreachable" ||
        result.data?.checks.schema_status === "incomplete"
      ) {
        setApiStatus("degraded");
        const detail = result.data?.checks.database_detail;
        const schema = result.data?.checks.schema_status;
        setApiTitle(
          `API reachable at ${result.endpointUrl}, database: ${result.data?.checks.database ?? "degraded"}${detail ? ` (${detail})` : ""}${schema && schema !== "unknown" ? `, schema: ${schema}` : ""}`
        );
      } else {
        setApiStatus("online");
        setApiTitle(
          `Connected: ${result.endpointUrl} (DB: ${result.data?.checks.database ?? "ok"}, ${result.latencyMs}ms)`
        );
      }
    });
    return () => {
      active = false;
    };
  }, []);

  useEffect(() => {
    if (isDemoMode || !accessToken || !activeOrgId) {
      const id = requestAnimationFrame(() => setLiveNotifications(null));
      return () => cancelAnimationFrame(id);
    }
    let active = true;
    void fetchNotificationsApi(accessToken, activeOrgId).then((res) => {
      if (!active) return;
      if (res.ok && res.data) {
        setLiveNotifications(res.data);
        setUnreadCount(res.data.filter((n) => !n.is_read).length);
      }
    });
    return () => {
      active = false;
    };
  }, [accessToken, activeOrgId, isDemoMode, realtime.lastEventAt]);

  const currentItem =
    DASHBOARD_NAV_ITEMS.find((item) => item.href === pathname) ??
    DASHBOARD_NAV_ITEMS.find(
      (item) => item.href !== "/dashboard" && pathname.startsWith(`${item.href}/`)
    ) ??
    DASHBOARD_NAV_ITEMS[0];

  const handleSignOut = async () => {
    await signOut();
    toast.info("Signed out of CyberSentinel AI session");
    router.push("/login");
  };

  const roleLabel =
    activeRole === "administrator"
      ? "Administrator"
      : activeRole === "soc_analyst"
        ? "SOC Analyst"
        : activeRole === "viewer"
          ? "Viewer"
          : isDemoMode
            ? "Demo Operator"
            : "Authenticated";

  return (
    <header className="border-border bg-background/85 sticky top-0 z-30 flex h-16 shrink-0 items-center justify-between gap-2 border-b px-3 backdrop-blur-xl sm:gap-3 sm:px-6">
      <div className="flex min-w-0 flex-1 items-center gap-2 sm:gap-3">
        <SidebarTrigger aria-label="Toggle dashboard sidebar" className="shrink-0" />
        <div className="bg-border hidden h-5 w-px sm:block" />
        <div className="min-w-0 flex-1">
          <h1 className="font-heading truncate text-sm font-semibold sm:text-base">
            {currentItem.title}
          </h1>
          <p className="text-muted-foreground hidden truncate text-xs lg:block">
            {currentItem.description}
          </p>
        </div>
      </div>

      <div className="flex shrink-0 items-center gap-1.5 sm:gap-2">
        {/* Global Search / Command Palette */}
        <Button
          type="button"
          variant="outline"
          size="sm"
          aria-label="Open SOC search and command palette"
          onClick={onOpenCommandPalette}
          className="text-muted-foreground gap-2"
        >
          <Search className="size-3.5" />
          <span className="hidden xl:inline">Search SOC...</span>
          <kbd className="border-border bg-muted hidden rounded border px-1.5 py-0.5 font-mono text-[10px] sm:inline-block">
            Ctrl+K
          </kbd>
        </Button>

        {/* Demo Mode or Realtime Live Indicator */}
        {isDemoMode || !user ? (
          <Badge
            variant="warning"
            className="hidden gap-1 font-mono text-[10px] xl:inline-flex"
          >
            <FlaskConical className="size-3" />
            DEMO MODE
          </Badge>
        ) : (
          <Badge
            title={
              realtime.errorMessage ??
              (realtime.status === "subscribed"
                ? "Supabase Realtime connected for active organization"
                : "Supabase Auth active; Realtime stream on standby (REST API active)")
            }
            variant={
              realtime.status === "subscribed"
                ? "success"
                : realtime.status === "error"
                  ? "warning"
                  : "default"
            }
            className="hidden gap-1 font-mono text-[10px] xl:inline-flex"
          >
            <Radio className="size-3" />
            {realtime.status === "subscribed"
              ? "Realtime: Live"
              : realtime.status === "error"
                ? "Realtime: Standby"
                : "Auth: Active"}
          </Badge>
        )}

        {/* Live FastAPI Health Pill */}
        <Link href="/dashboard/integrations" className="hidden lg:inline-flex">
          <Badge
            title={apiTitle}
            variant={
              apiStatus === "online"
                ? "success"
                : apiStatus === "degraded"
                  ? "warning"
                  : apiStatus === "checking"
                    ? "secondary"
                    : "outline"
            }
            className="gap-1 font-mono text-[10px]"
          >
            <Activity className="size-3" />
            API:{" "}
            {apiStatus === "online"
              ? "Connected"
              : apiStatus === "degraded"
                ? "Degraded"
                : apiStatus === "checking"
                  ? "..."
                  : "Standby"}
          </Badge>
        </Link>

        <ThemeToggle />

        {/* Notifications Dropdown */}
        <DropdownMenu>
          <DropdownMenuTrigger asChild>
            <Button
              type="button"
              variant="outline"
              size="icon-sm"
              className="relative"
              aria-label="Open notifications"
            >
              <Bell className="size-4" />
              {unreadCount > 0 && (
                <span className="absolute -top-1 -right-1 flex size-4 items-center justify-center rounded-full bg-[#EF4444] text-[10px] font-bold text-white">
                  {unreadCount}
                </span>
              )}
            </Button>
          </DropdownMenuTrigger>
          <DropdownMenuContent align="end" className="w-80">
            <DropdownMenuLabel className="flex items-center justify-between">
              <span>SOC Notifications {isDemoMode ? "(Demo)" : ""}</span>
              <button
                type="button"
                onClick={() => {
                  setUnreadCount(0);
                  toast.success("All notifications marked as read");
                }}
                className="text-primary inline-flex items-center gap-1 text-[11px] font-normal hover:underline"
              >
                <CheckCheck className="size-3" />
                Mark read
              </button>
            </DropdownMenuLabel>
            <DropdownMenuSeparator />
            {liveNotifications ? (
              liveNotifications.length === 0 ? (
                <div className="text-muted-foreground px-3 py-4 text-center text-xs">
                  No notifications yet.
                </div>
              ) : (
                liveNotifications.slice(0, 6).map((item) => (
                  <DropdownMenuItem
                    key={item.id}
                    onClick={() => {
                      if (!item.is_read && accessToken && activeOrgId) {
                        void markNotificationReadApi(accessToken, item.id, activeOrgId);
                        setLiveNotifications((prev) =>
                          prev
                            ? prev.map((n) =>
                                n.id === item.id ? { ...n, is_read: true } : n
                              )
                            : prev
                        );
                        setUnreadCount((c) => Math.max(0, c - 1));
                      }
                      router.push(item.link_path ?? "/dashboard/alerts");
                    }}
                    className="flex flex-col items-start gap-0.5 py-2.5"
                  >
                    <span className="text-xs font-medium">{item.title}</span>
                    <span className="text-muted-foreground font-mono text-[11px]">
                      {item.message}
                    </span>
                  </DropdownMenuItem>
                ))
              )
            ) : (
              DEMO_NOTIFICATIONS.map((item) => (
                <DropdownMenuItem
                  key={item.id}
                  onClick={() => router.push("/dashboard/alerts")}
                  className="flex flex-col items-start gap-0.5 py-2.5"
                >
                  <span className="text-xs font-medium">{item.title}</span>
                  <span className="text-muted-foreground font-mono text-[11px]">
                    {item.detail}
                  </span>
                </DropdownMenuItem>
              ))
            )}
          </DropdownMenuContent>
        </DropdownMenu>

        {/* Operator Profile Menu */}
        <DropdownMenu>
          <DropdownMenuTrigger asChild>
            <Button
              type="button"
              variant="outline"
              size="sm"
              className="gap-2"
              aria-label="Open profile menu"
            >
              <span className="flex size-5 items-center justify-center rounded-full bg-[#00D9FF]/20 text-[#00D9FF]">
                <User className="size-3.5" />
              </span>
              <span className="hidden max-w-28 truncate text-xs font-medium lg:inline">
                {displayName}
              </span>
            </Button>
          </DropdownMenuTrigger>
          <DropdownMenuContent align="end" className="w-64">
            <DropdownMenuLabel>
              <p className="truncate text-xs font-semibold">{displayName}</p>
              <p className="text-muted-foreground truncate font-mono text-[11px] font-normal">
                {displayEmail}
              </p>
              <Badge variant="purple" className="mt-1.5 font-mono text-[10px]">
                Role: {roleLabel}
              </Badge>
            </DropdownMenuLabel>

            {memberships.length > 0 && (
              <>
                <DropdownMenuSeparator />
                <DropdownMenuLabel className="text-muted-foreground text-[10px] tracking-wider uppercase">
                  Organization
                </DropdownMenuLabel>
                {memberships.map((m) => (
                  <DropdownMenuItem
                    key={m.organization_id}
                    onClick={() => {
                      switchOrganization(m.organization_id);
                      toast.success(`Switched organization to ${m.organization_name}`);
                    }}
                  >
                    <Building2 className="size-4" />
                    <span className="flex-1 truncate">{m.organization_name}</span>
                    {m.organization_id === activeOrgId && (
                      <Badge variant="success" className="text-[10px]">
                        Active
                      </Badge>
                    )}
                  </DropdownMenuItem>
                ))}
              </>
            )}

            <DropdownMenuSeparator />
            <DropdownMenuItem onClick={() => router.push("/dashboard/users")}>
              <Users className="size-4" />
              Users &amp; RBAC
            </DropdownMenuItem>
            <DropdownMenuItem onClick={() => router.push("/dashboard/settings")}>
              <Settings className="size-4" />
              Profile &amp; Settings
            </DropdownMenuItem>
            <DropdownMenuItem onClick={() => router.push("/demo")}>
              <Shield className="size-4" />
              API Health Diagnostics
            </DropdownMenuItem>
            <DropdownMenuSeparator />
            <DropdownMenuItem
              onClick={() => void handleSignOut()}
              className="text-destructive focus:text-destructive"
            >
              <LogOut className="size-4" />
              Sign Out
            </DropdownMenuItem>
          </DropdownMenuContent>
        </DropdownMenu>
      </div>
    </header>
  );
}
