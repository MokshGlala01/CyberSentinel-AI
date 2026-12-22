import { render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

let mockAuthState = {
  accessToken: "mock-jwt-token" as string | null,
  activeOrgId: "11111111-1111-4111-8111-111111111111" as string | null,
  activeRole: "viewer" as "administrator" | "soc_analyst" | "viewer" | null,
  isDemoMode: false,
  user: { id: "user-1", email: "user@sentinel.test" },
  displayName: "Test Operator",
};

vi.mock("next/navigation", () => ({
  useRouter: () => ({ push: vi.fn(), replace: vi.fn() }),
  useSearchParams: () => new URLSearchParams(),
  usePathname: () => "/dashboard/vulnerabilities",
}));

vi.mock("sonner", () => ({
  toast: { success: vi.fn(), error: vi.fn(), info: vi.fn() },
}));

vi.mock("@/components/auth/auth-context", () => ({
  useAuth: () => mockAuthState,
}));

import AiDetectionPage from "@/app/dashboard/ai-detection/page";
import VulnerabilitiesPage from "@/app/dashboard/vulnerabilities/page";
import { createAssetApi, fetchDashboardMetricsApi, probeBackendHealth } from "@/lib/api";

describe("ML Results Display, API Error Handling & Role-Based UI Permissions", () => {
  const originalFetch = globalThis.fetch;

  beforeEach(() => {
    mockAuthState = {
      accessToken: null,
      activeOrgId: null,
      activeRole: "administrator",
      isDemoMode: true,
      user: { id: "user-1", email: "demo@sentinel.test" },
      displayName: "Demo Admin",
    };
  });

  afterEach(() => {
    globalThis.fetch = originalFetch;
  });

  it("renders Random Forest and Isolation Forest models, metrics, and limitations", async () => {
    render(<AiDetectionPage />);

    expect(
      (await screen.findAllByText(/unsw_nb15_random_forest/i)).length
    ).toBeGreaterThan(0);
    expect(screen.getAllByText(/unsw_nb15_isolation_forest/i).length).toBeGreaterThan(0);
    expect(screen.getAllByText(/UNSW-NB15/i).length).toBeGreaterThan(0);
    expect(screen.getAllByText(/Not Evaluated/i).length).toBeGreaterThan(0);
  });

  it("handles HTTP errors and network failures cleanly in API helpers", async () => {
    // 1. Health probe returns ok: false on HTTP 503
    globalThis.fetch = vi.fn().mockResolvedValueOnce(
      new Response(JSON.stringify({ detail: "Database unavailable" }), {
        status: 503,
        headers: { "Content-Type": "application/json" },
      })
    );
    const unhealthy = await probeBackendHealth();
    expect(unhealthy.ok).toBe(false);
    expect(unhealthy.error).toContain("503");

    // 2. Dashboard metrics extracts FastAPI { detail } error on 401
    globalThis.fetch = vi.fn().mockResolvedValueOnce(
      new Response(JSON.stringify({ detail: "Authentication required." }), {
        status: 401,
        headers: { "Content-Type": "application/json" },
      })
    );
    const unauth = await fetchDashboardMetricsApi("bad-token", "live", "org-1");
    expect(unauth.ok).toBe(false);
    expect(unauth.error).toBe("Authentication required.");

    // 3. Asset creation surfaces 403 public IP rejection
    globalThis.fetch = vi
      .fn()
      .mockResolvedValueOnce(
        new Response(
          JSON.stringify({ detail: "Asset IP is outside private/lab allowlists." }),
          { status: 403, headers: { "Content-Type": "application/json" } }
        )
      );
    const forbidden = await createAssetApi("tok", {
      hostname: "public-box",
      ip_address: "8.8.8.8",
      asset_type: "server",
      criticality: "high",
      authorization_confirmed: true,
    });
    expect(forbidden.ok).toBe(false);
    expect(forbidden.error).toContain("allowlists");

    // 4. Network exception is caught and returned as ok: false
    globalThis.fetch = vi.fn().mockRejectedValueOnce(new Error("ECONNREFUSED"));
    const down = await probeBackendHealth();
    expect(down.ok).toBe(false);
    expect(down.error).toContain("ECONNREFUSED");
  });

  it("restricts asset registration and status edits for Viewer role", async () => {
    mockAuthState = {
      accessToken: "viewer-token",
      activeOrgId: "11111111-1111-4111-8111-111111111111",
      activeRole: "viewer",
      isDemoMode: false,
      user: { id: "viewer-1", email: "viewer@sentinel.test" },
      displayName: "SOC Viewer",
    };

    globalThis.fetch = vi.fn().mockImplementation(
      async () =>
        new Response(JSON.stringify([]), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        })
    );

    render(<VulnerabilitiesPage />);

    await waitFor(() => {
      expect(
        screen.getByText(/ROLE:\s*viewer\s*\(ADMIN TO REGISTER\)/i)
      ).toBeInTheDocument();
    });
    expect(
      screen.queryByRole("button", { name: /register authorized asset/i })
    ).not.toBeInTheDocument();
    expect(
      screen.queryByRole("button", { name: /export pdf report/i })
    ).not.toBeInTheDocument();
  });

  it("enables asset registration and PDF export for Administrator role", async () => {
    mockAuthState = {
      accessToken: "admin-token",
      activeOrgId: "11111111-1111-4111-8111-111111111111",
      activeRole: "administrator",
      isDemoMode: false,
      user: { id: "admin-1", email: "admin@sentinel.test" },
      displayName: "SOC Admin",
    };

    globalThis.fetch = vi.fn().mockImplementation(
      async () =>
        new Response(JSON.stringify([]), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        })
    );

    render(<VulnerabilitiesPage />);

    expect(
      await screen.findByRole("button", { name: /register authorized asset/i })
    ).toBeInTheDocument();
    expect(
      screen.getByRole("button", { name: /export pdf report/i })
    ).toBeInTheDocument();
  });
});
