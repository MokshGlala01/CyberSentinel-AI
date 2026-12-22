import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

const refreshAuthMock = vi.fn().mockResolvedValue(undefined);
const switchToDemoModeMock = vi.fn().mockResolvedValue(undefined);

const mockAuth = {
  user: null as { id: string } | null,
  activeRole: null as "administrator" | "soc_analyst" | "viewer" | null,
  memberships: [] as Array<{
    organization_id: string;
    organization_name: string;
    organization_slug: string;
    role: "administrator" | "soc_analyst" | "viewer";
  }>,
  activeOrgId: null as string | null,
  isDemoMode: true,
  backendStatus: "idle",
  backendError: null as string | null,
  refreshAuth: refreshAuthMock,
  switchToDemoMode: switchToDemoModeMock,
};

vi.mock("@/components/auth/auth-context", () => ({
  useAuth: () => mockAuth,
}));

vi.mock("sonner", () => ({
  toast: {
    info: vi.fn(),
    success: vi.fn(),
    error: vi.fn(),
  },
}));

import { DemoModeBanner } from "@/components/demo-mode-banner";
import { fetchBackendCurrentUserResult, getApiBaseUrl, getApiV1Url } from "@/lib/api";

describe("API URL normalization, Backend Error Diagnostics & Demo Mode Consistency", () => {
  const originalApiUrl = process.env.NEXT_PUBLIC_API_URL;
  const originalFetch = global.fetch;

  beforeEach(() => {
    refreshAuthMock.mockReset();
    switchToDemoModeMock.mockReset();
    mockAuth.user = null;
    mockAuth.activeRole = null;
    mockAuth.memberships = [];
    mockAuth.activeOrgId = null;
    mockAuth.isDemoMode = true;
    mockAuth.backendStatus = "idle";
    mockAuth.backendError = null;
  });

  afterEach(() => {
    if (originalApiUrl === undefined) delete process.env.NEXT_PUBLIC_API_URL;
    else process.env.NEXT_PUBLIC_API_URL = originalApiUrl;
    global.fetch = originalFetch;
  });

  it("normalizes NEXT_PUBLIC_API_URL without duplicating /api/v1", () => {
    process.env.NEXT_PUBLIC_API_URL =
      "https://cybersentinel-ai-1-1jna.onrender.com/api/v1/";
    expect(getApiBaseUrl()).toBe("https://cybersentinel-ai-1-1jna.onrender.com");
    expect(getApiV1Url()).toBe("https://cybersentinel-ai-1-1jna.onrender.com/api/v1");

    process.env.NEXT_PUBLIC_API_URL =
      "https://cybersentinel-ai-1-1jna.onrender.com/api/v1/api/v1";
    expect(getApiV1Url()).toBe("https://cybersentinel-ai-1-1jna.onrender.com/api/v1");
  });

  it("classifies backend /auth/me failure kinds accurately", async () => {
    process.env.NEXT_PUBLIC_API_URL = "https://cybersentinel-ai-1-1jna.onrender.com";

    global.fetch = vi.fn().mockRejectedValueOnce(new TypeError("Failed to fetch"));
    const netErr = await fetchBackendCurrentUserResult("tok");
    expect(netErr.ok).toBe(false);
    expect(netErr.errorKind).toBe("unreachable");

    global.fetch = vi.fn().mockResolvedValueOnce(
      new Response(JSON.stringify({ detail: "Invalid token" }), {
        status: 401,
        headers: { "Content-Type": "application/json" },
      })
    );
    const authErr = await fetchBackendCurrentUserResult("tok");
    expect(authErr.errorKind).toBe("unauthorized");

    global.fetch = vi.fn().mockResolvedValueOnce(
      new Response(JSON.stringify({ detail: "No org" }), {
        status: 403,
        headers: { "Content-Type": "application/json" },
      })
    );
    const orgErr = await fetchBackendCurrentUserResult("tok");
    expect(orgErr.errorKind).toBe("no_organization");

    global.fetch = vi.fn().mockResolvedValueOnce(
      new Response(JSON.stringify({ detail: "Missing auth.users" }), {
        status: 409,
        headers: { "Content-Type": "application/json" },
      })
    );
    const conflictErr = await fetchBackendCurrentUserResult("tok");
    expect(conflictErr.errorKind).toBe("sync_conflict");

    global.fetch = vi.fn().mockResolvedValueOnce(
      new Response(JSON.stringify({ detail: "DB down" }), {
        status: 503,
        headers: { "Content-Type": "application/json" },
      })
    );
    const dbErr = await fetchBackendCurrentUserResult("tok");
    expect(dbErr.errorKind).toBe("database_unavailable");
  });

  it("does NOT show Demo Mode Active when Supabase Auth is active but API is unreachable", async () => {
    const user = userEvent.setup();
    mockAuth.user = { id: "u-1" };
    mockAuth.isDemoMode = false;
    mockAuth.memberships = [];
    mockAuth.activeOrgId = null;
    mockAuth.backendStatus = "unreachable";
    mockAuth.backendError = "Failed to fetch";

    render(<DemoModeBanner />);

    expect(
      screen.getByText(/Supabase Auth Active — Backend Verification Unavailable/i)
    ).toBeInTheDocument();
    expect(screen.queryByText(/Demo Mode Active:/i)).not.toBeInTheDocument();
    expect(screen.getByText(/API Unreachable \/ CORS/i)).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: /^retry$/i }));
    expect(refreshAuthMock).toHaveBeenCalledTimes(1);

    await user.click(screen.getByRole("button", { name: /switch to demo mode/i }));
    expect(switchToDemoModeMock).toHaveBeenCalledTimes(1);
  });

  it("shows Authenticated Session when org membership is verified", () => {
    mockAuth.user = { id: "u-1" };
    mockAuth.isDemoMode = false;
    mockAuth.activeRole = "administrator";
    mockAuth.activeOrgId = "org-1";
    mockAuth.memberships = [
      {
        organization_id: "org-1",
        organization_name: "CyberSentinel Lab",
        organization_slug: "cybersentinel-lab",
        role: "administrator",
      },
    ];

    render(<DemoModeBanner />);

    expect(screen.getByText(/Authenticated Session:/i)).toBeInTheDocument();
    expect(screen.getByText(/CyberSentinel Lab/i)).toBeInTheDocument();
    expect(screen.queryByText(/Demo Mode Active:/i)).not.toBeInTheDocument();
  });

  it("shows Demo Mode Active only in an isolated Demo Mode session", () => {
    mockAuth.user = null;
    mockAuth.isDemoMode = true;

    render(<DemoModeBanner />);

    expect(screen.getByText(/Demo Mode Active:/i)).toBeInTheDocument();
    expect(screen.getByText(/Synthetic Telemetry · Demo Mode/i)).toBeInTheDocument();
  });
});
