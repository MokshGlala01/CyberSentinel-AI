import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";

const toastSuccessMock = vi.fn();
const toastErrorMock = vi.fn();

vi.mock("next/navigation", () => ({
  useRouter: () => ({ push: vi.fn(), replace: vi.fn() }),
  useSearchParams: () => new URLSearchParams(),
  usePathname: () => "/dashboard/incidents",
}));

vi.mock("sonner", () => ({
  toast: {
    success: (...args: unknown[]) => toastSuccessMock(...args),
    error: (...args: unknown[]) => toastErrorMock(...args),
    info: vi.fn(),
  },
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

import IncidentsPage from "@/app/dashboard/incidents/page";
import { SeverityBadge } from "@/components/dashboard/severity-badge";
import { PHASE5_DEMO_INCIDENTS } from "@/data/phase5-demo-data";

describe("Alert Severity Classification & Incident Management", () => {
  it("renders all five alert severity classifications with correct labels", () => {
    const levels = ["critical", "high", "medium", "low", "info"] as const;
    const { rerender } = render(<SeverityBadge severity="critical" />);

    for (const lvl of levels) {
      rerender(<SeverityBadge severity={lvl} />);
      expect(screen.getByText(new RegExp(`^${lvl}$`, "i"))).toBeInTheDocument();
    }
  });

  it("displays seeded incidents and filters by search query", async () => {
    const user = userEvent.setup();
    render(<IncidentsPage />);

    const firstCase = PHASE5_DEMO_INCIDENTS[0].case_number;
    expect(await screen.findByText(firstCase)).toBeInTheDocument();

    const searchInput = screen.getByPlaceholderText(/search case # or title/i);
    await user.type(searchInput, "NON_EXISTENT_CASE_000");

    await waitFor(() => {
      expect(screen.queryByText(firstCase)).not.toBeInTheDocument();
    });
  });

  it("creates a new incident in Demo Mode after validating required title", async () => {
    const user = userEvent.setup();
    render(<IncidentsPage />);

    const newBtn = await screen.findByRole("button", { name: /create incident case/i });
    await user.click(newBtn);

    const submitBtn = await screen.findByRole("button", { name: /^create case$/i });
    await user.click(submitBtn);
    expect(toastErrorMock).toHaveBeenCalled();

    const titleInput = screen.getByPlaceholderText(/unusual outbound data transfer/i);
    await user.type(titleInput, "Unit Test Correlated Ransomware Signal");
    await user.click(submitBtn);

    expect(
      await screen.findByText("Unit Test Correlated Ransomware Signal")
    ).toBeInTheDocument();
  });
});
