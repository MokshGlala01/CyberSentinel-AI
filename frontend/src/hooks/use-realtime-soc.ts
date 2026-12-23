"use client";

import {
  useRealtimeSocContext,
  type RealtimeState,
  type RealtimeStatus,
} from "@/components/providers/realtime-soc-provider";

export type { RealtimeState, RealtimeStatus };

/**
 * Consume the centralized organization-scoped Supabase Realtime subscription
 * owned by RealtimeSocProvider inside DashboardShell.
 */
export function useRealtimeSoc(): RealtimeState {
  return useRealtimeSocContext();
}
