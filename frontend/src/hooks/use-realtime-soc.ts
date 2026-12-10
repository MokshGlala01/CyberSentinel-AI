"use client";

import { useEffect, useState } from "react";
import { toast } from "sonner";

import { useAuth } from "@/components/auth/auth-context";
import { createSupabaseBrowserClient } from "@/lib/supabase/client";

export interface RealtimeState {
  status: "demo" | "connecting" | "subscribed" | "standby";
  lastEventAt: string | null;
}

export function useRealtimeSoc(): RealtimeState {
  const { isDemoMode, user, activeOrgId } = useAuth();
  const [status, setStatus] = useState<RealtimeState["status"]>("standby");
  const [lastEventAt, setLastEventAt] = useState<string | null>(null);

  useEffect(() => {
    if (isDemoMode || !user || !activeOrgId) {
      const id = requestAnimationFrame(() => setStatus("demo"));
      return () => cancelAnimationFrame(id);
    }

    const supabase = createSupabaseBrowserClient();
    if (!supabase) {
      const id = requestAnimationFrame(() => setStatus("standby"));
      return () => cancelAnimationFrame(id);
    }

    const startId = requestAnimationFrame(() => setStatus("connecting"));

    const channel = supabase
      .channel(`soc-org-${activeOrgId}`)
      .on(
        "postgres_changes",
        {
          event: "INSERT",
          schema: "public",
          table: "alerts",
          filter: `organization_id=eq.${activeOrgId}`,
        },
        (payload) => {
          const title = String(
            (payload.new as { title?: string })?.title ?? "New security alert"
          );
          setLastEventAt(new Date().toLocaleTimeString());
          toast.warning("Live Alert Received", { description: title });
        }
      )
      .on(
        "postgres_changes",
        {
          event: "INSERT",
          schema: "public",
          table: "incidents",
          filter: `organization_id=eq.${activeOrgId}`,
        },
        (payload) => {
          const title = String(
            (payload.new as { title?: string })?.title ?? "New incident created"
          );
          setLastEventAt(new Date().toLocaleTimeString());
          toast.info("Incident Stream Update", { description: title });
        }
      )
      .on(
        "postgres_changes",
        {
          event: "INSERT",
          schema: "public",
          table: "notifications",
          filter: `organization_id=eq.${activeOrgId}`,
        },
        (payload) => {
          const msg = String(
            (payload.new as { title?: string })?.title ?? "SOC Notification"
          );
          setLastEventAt(new Date().toLocaleTimeString());
          toast.info(msg);
        }
      )
      .subscribe((subStatus) => {
        if (subStatus === "SUBSCRIBED") {
          setStatus("subscribed");
        } else if (subStatus === "CHANNEL_ERROR" || subStatus === "TIMED_OUT") {
          setStatus("standby");
        }
      });

    return () => {
      cancelAnimationFrame(startId);
      void supabase.removeChannel(channel);
    };
  }, [activeOrgId, isDemoMode, user]);

  return { status, lastEventAt };
}
