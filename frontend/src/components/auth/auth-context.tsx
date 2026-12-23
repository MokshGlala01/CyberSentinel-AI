"use client";

import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useState,
  type ReactNode,
} from "react";
import type { Session, User } from "@supabase/supabase-js";

import {
  fetchBackendCurrentUserResult,
  type BackendCurrentUser,
  type BackendUserErrorKind,
  type OrganizationMembership,
  type RoleType,
} from "@/lib/api";
import { createSupabaseBrowserClient } from "@/lib/supabase/client";
import { DEMO_MODE_COOKIE, isSupabaseConfigured } from "@/lib/supabase/config";

export type BackendAuthStatus = "idle" | "checking" | "connected" | BackendUserErrorKind;

interface AuthContextValue {
  loading: boolean;
  isSupabaseEnabled: boolean;
  isDemoMode: boolean;
  session: Session | null;
  user: User | null;
  accessToken: string | null;
  backendProfile: BackendCurrentUser | null;
  backendStatus: BackendAuthStatus;
  backendError: string | null;
  memberships: OrganizationMembership[];
  activeOrgId: string | null;
  activeRole: RoleType | null;
  displayName: string;
  displayEmail: string;
  enterDemoMode: () => void;
  exitDemoMode: () => void;
  switchToDemoMode: () => Promise<void>;
  signOut: () => Promise<void>;
  switchOrganization: (orgId: string) => void;
  refreshAuth: () => Promise<void>;
}

const AuthContext = createContext<AuthContextValue | null>(null);

function hasDemoCookie(): boolean {
  if (typeof document === "undefined") return false;
  return document.cookie
    .split(";")
    .some((part) => part.trim().startsWith(`${DEMO_MODE_COOKIE}=1`));
}

function writeDemoCookie(enabled: boolean): void {
  if (typeof document === "undefined") return;
  if (enabled) {
    document.cookie = `${DEMO_MODE_COOKIE}=1; path=/; max-age=${60 * 60 * 24 * 7}; SameSite=Lax`;
  } else {
    document.cookie = `${DEMO_MODE_COOKIE}=; path=/; max-age=0; SameSite=Lax`;
  }
}

export function AuthProvider({ children }: { children: ReactNode }) {
  const supabaseEnabled = isSupabaseConfigured();
  const [loading, setLoading] = useState(true);
  const [session, setSession] = useState<Session | null>(null);
  const [demoCookieActive, setDemoCookieActive] = useState(false);
  const [backendProfile, setBackendProfile] = useState<BackendCurrentUser | null>(null);
  const [backendStatus, setBackendStatus] = useState<BackendAuthStatus>("idle");
  const [backendError, setBackendError] = useState<string | null>(null);
  const [selectedOrgId, setSelectedOrgId] = useState<string | null>(null);

  const loadBackendContext = useCallback(
    async (nextSession: Session | null, preferredOrgId?: string | null) => {
      if (!nextSession?.access_token) {
        setBackendProfile(null);
        setBackendStatus("idle");
        setBackendError(null);
        return;
      }
      setBackendStatus("checking");
      setBackendError(null);
      const result = await fetchBackendCurrentUserResult(
        nextSession.access_token,
        preferredOrgId
      );
      if (result.ok && result.data) {
        setBackendProfile(result.data);
        if (result.data.memberships.length === 0) {
          setBackendStatus("no_organization");
          setBackendError("User does not belong to any organization.");
        } else {
          setBackendStatus("connected");
          setBackendError(null);
        }
        if (result.data.active_organization_id && !preferredOrgId) {
          setSelectedOrgId(result.data.active_organization_id);
        }
      } else {
        setBackendProfile(null);
        setBackendStatus(result.errorKind ?? "error");
        setBackendError(result.error ?? "Unable to verify backend permissions.");
      }
    },
    []
  );

  const refreshAuth = useCallback(async () => {
    const supabase = createSupabaseBrowserClient();
    setDemoCookieActive(hasDemoCookie());

    if (!supabase) {
      setSession(null);
      setBackendProfile(null);
      setLoading(false);
      return;
    }

    const { data } = await supabase.auth.getSession();
    setSession(data.session ?? null);
    await loadBackendContext(data.session ?? null, selectedOrgId);
    setLoading(false);
  }, [loadBackendContext, selectedOrgId]);

  useEffect(() => {
    let active = true;
    const supabase = createSupabaseBrowserClient();

    const init = async () => {
      const demoFlag = hasDemoCookie();
      if (!supabase) {
        if (!active) return;
        setDemoCookieActive(true);
        setLoading(false);
        return;
      }

      const { data } = await supabase.auth.getSession();
      if (!active) return;
      setSession(data.session ?? null);
      setDemoCookieActive(demoFlag);
      await loadBackendContext(data.session ?? null);
      if (active) setLoading(false);
    };

    void init();

    if (!supabase) {
      return () => {
        active = false;
      };
    }

    const {
      data: { subscription },
    } = supabase.auth.onAuthStateChange((_event, nextSession) => {
      if (!active) return;
      setSession(nextSession ?? null);
      if (nextSession) {
        writeDemoCookie(false);
        setDemoCookieActive(false);
      }
      void loadBackendContext(nextSession ?? null);
    });

    return () => {
      active = false;
      subscription.unsubscribe();
    };
  }, [loadBackendContext]);

  const enterDemoMode = useCallback(() => {
    writeDemoCookie(true);
    setDemoCookieActive(true);
  }, []);

  const exitDemoMode = useCallback(() => {
    writeDemoCookie(false);
    setDemoCookieActive(false);
  }, []);

  const signOut = useCallback(async () => {
    const supabase = createSupabaseBrowserClient();
    if (supabase) {
      await supabase.auth.signOut();
    }
    writeDemoCookie(false);
    setDemoCookieActive(false);
    setSession(null);
    setBackendProfile(null);
    setBackendStatus("idle");
    setBackendError(null);
    setSelectedOrgId(null);
  }, []);

  const switchToDemoMode = useCallback(async () => {
    const supabase = createSupabaseBrowserClient();
    if (supabase) {
      await supabase.auth.signOut();
    }
    writeDemoCookie(true);
    setDemoCookieActive(true);
    setSession(null);
    setBackendProfile(null);
    setBackendStatus("idle");
    setBackendError(null);
    setSelectedOrgId(null);
  }, []);

  const switchOrganization = useCallback(
    (orgId: string) => {
      setSelectedOrgId(orgId);
      if (session) {
        void loadBackendContext(session, orgId);
      }
    },
    [loadBackendContext, session]
  );

  const user = session?.user ?? null;
  const isDemoMode = !user && (demoCookieActive || !supabaseEnabled);

  const memberships = useMemo(() => backendProfile?.memberships ?? [], [backendProfile]);

  const activeOrgId =
    selectedOrgId ??
    backendProfile?.active_organization_id ??
    memberships[0]?.organization_id ??
    null;

  const activeRole: RoleType | null = useMemo(() => {
    if (
      backendProfile?.active_role &&
      backendProfile.active_organization_id === activeOrgId
    ) {
      return backendProfile.active_role;
    }
    const matched = memberships.find((m) => m.organization_id === activeOrgId);
    return matched?.role ?? null;
  }, [activeOrgId, backendProfile, memberships]);

  const displayEmail =
    backendProfile?.email ?? user?.email ?? "analyst@cybersentinel.demo";
  const displayName =
    backendProfile?.full_name ??
    (user?.user_metadata?.full_name as string | undefined) ??
    (user ? displayEmail.split("@")[0] : "A. Sharma (Demo)");

  const value: AuthContextValue = {
    loading,
    isSupabaseEnabled: supabaseEnabled,
    isDemoMode,
    session,
    user,
    accessToken: session?.access_token ?? null,
    backendProfile,
    backendStatus,
    backendError,
    memberships,
    activeOrgId,
    activeRole,
    displayName,
    displayEmail,
    enterDemoMode,
    exitDemoMode,
    switchToDemoMode,
    signOut,
    switchOrganization,
    refreshAuth,
  };

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export function useAuth(): AuthContextValue {
  const ctx = useContext(AuthContext);
  if (!ctx) {
    throw new Error("useAuth must be used within an AuthProvider.");
  }
  return ctx;
}
