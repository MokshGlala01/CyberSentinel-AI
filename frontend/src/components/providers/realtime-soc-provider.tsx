"use client";

import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useRef,
  useState,
  type ReactNode,
} from "react";
import type { RealtimeChannel } from "@supabase/supabase-js";
import { toast } from "sonner";

import { useAuth } from "@/components/auth/auth-context";
import { createSupabaseBrowserClient } from "@/lib/supabase/client";

export type RealtimeStatus = "demo" | "connecting" | "subscribed" | "standby" | "error";

export interface RealtimeState {
  status: RealtimeStatus;
  lastEventAt: string | null;
  errorMessage: string | null;
  reconnect: () => void;
}

const DEFAULT_REALTIME_STATE: RealtimeState = {
  status: "standby",
  lastEventAt: null,
  errorMessage: null,
  reconnect: () => {},
};

const RealtimeSocContext = createContext<RealtimeState>(DEFAULT_REALTIME_STATE);

export function RealtimeSocProvider({ children }: { children: ReactNode }) {
  const { isDemoMode, user, activeOrgId } = useAuth();
  const [status, setStatus] = useState<RealtimeStatus>("standby");
  const [lastEventAt, setLastEventAt] = useState<string | null>(null);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [reconnectTick, setReconnectTick] = useState(0);

  const channelRef = useRef<RealtimeChannel | null>(null);
  const instanceCounterRef = useRef(0);

  const reconnect = useCallback(() => {
    setReconnectTick((n) => n + 1);
  }, []);

  useEffect(() => {
    let active = true;

    if (isDemoMode || !user || !activeOrgId) {
      const id = requestAnimationFrame(() => {
        if (!active) return;
        setStatus("demo");
        setErrorMessage(null);
      });
      return () => {
        active = false;
        cancelAnimationFrame(id);
      };
    }

    const supabase = createSupabaseBrowserClient();
    if (!supabase) {
      const id = requestAnimationFrame(() => {
        if (!active) return;
        setStatus("standby");
        setErrorMessage("Supabase Realtime client is unavailable.");
      });
      return () => {
        active = false;
        cancelAnimationFrame(id);
      };
    }

    const startId = requestAnimationFrame(() => {
      if (!active) return;
      setStatus("connecting");
      setErrorMessage(null);
    });

    // Unique topic per mount lifecycle prevents Strict Mode double-mount or stale
    // cached channels from throwing "cannot add postgres_changes callbacks after subscribe()".
    instanceCounterRef.current += 1;
    const topic = `soc-org-${activeOrgId}-${instanceCounterRef.current}`;

    let localChannel: RealtimeChannel | null = null;

    try {
      const channel = supabase.channel(topic);
      // Register ALL postgres_changes listeners strictly BEFORE calling subscribe().
      channel
        .on(
          "postgres_changes",
          {
            event: "INSERT",
            schema: "public",
            table: "alerts",
            filter: `organization_id=eq.${activeOrgId}`,
          },
          (payload) => {
            if (!active) return;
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
            if (!active) return;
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
            if (!active) return;
            const msg = String(
              (payload.new as { title?: string })?.title ?? "SOC Notification"
            );
            setLastEventAt(new Date().toLocaleTimeString());
            toast.info(msg);
          }
        )
        .subscribe((subStatus, err) => {
          if (!active) return;
          if (subStatus === "SUBSCRIBED") {
            setStatus("subscribed");
            setErrorMessage(null);
          } else if (subStatus === "CHANNEL_ERROR" || subStatus === "TIMED_OUT") {
            setStatus("error");
            setErrorMessage(
              err?.message ??
                `Realtime stream ${subStatus.toLowerCase()}; REST API data remains active.`
            );
          } else if (subStatus === "CLOSED") {
            setStatus("standby");
          }
        });

      localChannel = channel;
      channelRef.current = channel;
    } catch (err) {
      const msg =
        err instanceof Error
          ? err.message
          : "Supabase Realtime subscription failed; falling back to REST API.";
      const errId = requestAnimationFrame(() => {
        if (!active) return;
        setStatus("error");
        setErrorMessage(msg);
      });
      return () => {
        active = false;
        cancelAnimationFrame(startId);
        cancelAnimationFrame(errId);
      };
    }

    return () => {
      active = false;
      cancelAnimationFrame(startId);
      const toRemove = localChannel;
      if (channelRef.current === toRemove) {
        channelRef.current = null;
      }
      if (toRemove) {
        void supabase.removeChannel(toRemove).catch(() => {
          // Ignore asynchronous teardown errors during unmount / route transitions
        });
      }
    };
  }, [activeOrgId, isDemoMode, reconnectTick, user]);

  return (
    <RealtimeSocContext.Provider value={{ status, lastEventAt, errorMessage, reconnect }}>
      {children}
    </RealtimeSocContext.Provider>
  );
}

export function useRealtimeSocContext(): RealtimeState {
  return useContext(RealtimeSocContext);
}
