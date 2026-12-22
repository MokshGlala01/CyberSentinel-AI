import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";

vi.mock("next/navigation", () => ({
  useRouter: () => ({ push: vi.fn(), replace: vi.fn() }),
  useSearchParams: () => new URLSearchParams(),
  usePathname: () => "/dashboard/events",
}));

vi.mock("sonner", () => ({
  toast: { success: vi.fn(), error: vi.fn(), info: vi.fn() },
}));

vi.mock("@/components/auth/auth-context", () => ({
  useAuth: () => ({
    accessToken: null,
    activeOrgId: null,
    activeRole: "administrator",
    isDemoMode: true,
    user: null,
    displayName: "Demo Admin",
  }),
}));

vi.mock("@/hooks/use-realtime-soc", () => ({
  useRealtimeSoc: () => ({ connected: false }),
}));

import EventsPage from "@/app/dashboard/events/page";
import { SocOverviewClient } from "@/components/dashboard/soc-overview-client";
import {
  buildDemoDashboardFallback,
  SYNTHETIC_DEMO_EVENTS,
} from "@/data/synthetic-demo-dataset";

describe("Dashboard Statistics & Security Events Search/Filtering", () => {
  it("computes accurate severity distribution totals for the synthetic dataset", () => {
    const metrics = buildDemoDashboardFallback();
    const severityTotal = metrics.severity_distribution.reduce(
      (sum, entry) => sum + entry.value,
      0
    );

    expect(metrics.total_events).toBe(SYNTHETIC_DEMO_EVENTS.length);
    expect(metrics.total_events).toBeGreaterThanOrEqual(200);
    expect(severityTotal).toBe(metrics.total_events);
    expect(metrics.is_realtime_monitoring).toBe(false);
    // Confirm synthetic telemetry exclusively uses RFC 5737 documentation IP prefixes
    for (const evt of SYNTHETIC_DEMO_EVENTS) {
      if (evt.source_ip) {
        expect(evt.source_ip).toMatch(/^(192\.0\.2\.|198\.51\.100\.|203\.0\.113\.)/);
      }
    }
  });

  it("renders dashboard KPI cards and Demo Mode notice without requiring a live API", async () => {
    render(<SocOverviewClient />);

    expect(await screen.findByText(/total security events/i)).toBeInTheDocument();
    expect(screen.getByText(/critical alerts/i)).toBeInTheDocument();
    expect(screen.getByText(/active incidents/i)).toBeInTheDocument();
    expect(screen.getByText(/security posture score/i)).toBeInTheDocument();
    expect(screen.getAllByText(/synthetic demo/i).length).toBeGreaterThan(0);
  });

  it("filters security events by source and search term", async () => {
    const user = userEvent.setup();
    render(<EventsPage />);

    const searchInput = await screen.findByPlaceholderText(
      /search host, ip, rule id, description/i
    );
    await user.type(searchInput, "SQL Injection");

    await waitFor(() => {
      const matchingRows = screen.getAllByText(/SQL Injection/i);
      expect(matchingRows.length).toBeGreaterThan(0);
    });

    // Clear and apply a query that matches zero synthetic records
    await user.clear(searchInput);
    await user.type(searchInput, "NO_SUCH_EVENT_XYZ_999");

    expect(
      await screen.findByText(/no security events match your active filters/i)
    ).toBeInTheDocument();
  });
});
