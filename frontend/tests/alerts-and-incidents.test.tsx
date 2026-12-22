import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";

const toastSuccessMock = vi.fn();
const toastErrorMock = vi.fn();
const mockAuthState = {
  accessToken: null as string | null,
  activeOrgId: null as string | null,
  activeRole: "administrator" as "administrator" | "soc_analyst" | "viewer" | null,
  isDemoMode: true,
  user: null as { id: string } | null,
  displayName: "Demo Admin",
};

const fetchIncidentsApiMock = vi.fn();
const fetchIncidentMetricsApiMock = vi.fn();
const fetchAlertsApiMock = vi.fn();
const fetchOrganizationMembersMock = vi.fn();
const fetchAssetsApiMock = vi.fn();
const createIncidentApiMock = vi.fn();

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
  useAuth: () => mockAuthState,
}));

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  return {
    ...actual,
    fetchIncidentsApi: (...args: unknown[]) => fetchIncidentsApiMock(...args),
    fetchIncidentMetricsApi: (...args: unknown[]) => fetchIncidentMetricsApiMock(...args),
    fetchAlertsApi: (...args: unknown[]) => fetchAlertsApiMock(...args),
    fetchOrganizationMembers: (...args: unknown[]) =>
      fetchOrganizationMembersMock(...args),
    fetchAssetsApi: (...args: unknown[]) => fetchAssetsApiMock(...args),
    createIncidentApi: (...args: unknown[]) => createIncidentApiMock(...args),
  };
});

import IncidentsPage from "@/app/dashboard/incidents/page";
import { SeverityBadge } from "@/components/dashboard/severity-badge";
import {
  DEMO_INCIDENTS_STORAGE_KEY,
  PHASE5_DEMO_INCIDENTS,
} from "@/data/phase5-demo-data";

describe("Alert Severity Classification & Incident Management", () => {
  beforeEach(() => {
    window.localStorage.clear();
    toastSuccessMock.mockReset();
    toastErrorMock.mockReset();
    fetchIncidentsApiMock.mockReset();
    fetchIncidentMetricsApiMock.mockReset();
    fetchAlertsApiMock.mockReset();
    fetchOrganizationMembersMock.mockReset();
    fetchAssetsApiMock.mockReset();
    createIncidentApiMock.mockReset();

    mockAuthState.accessToken = null;
    mockAuthState.activeOrgId = null;
    mockAuthState.activeRole = "administrator";
    mockAuthState.isDemoMode = true;
    mockAuthState.user = null;
  });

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

  it("creates an isolated Demo Mode incident with validation, persistence, and counter refresh", async () => {
    const user = userEvent.setup();
    render(<IncidentsPage />);

    const newBtn = await screen.findByRole("button", { name: /^create incident$/i });
    expect(newBtn).toBeEnabled();
    await user.click(newBtn);

    const submitBtn = await screen.findByRole("button", { name: /^create case$/i });
    await user.click(submitBtn);
    expect(toastErrorMock).toHaveBeenCalled();
    expect(screen.getByText(/minimum 3 characters/i)).toBeInTheDocument();

    await user.type(
      screen.getByLabelText(/incident title/i),
      "Unit Test Correlated Ransomware Signal"
    );
    await user.type(screen.getByLabelText(/affected endpoint/i), "test-ubuntu");
    await user.type(screen.getByLabelText(/tags/i), "ransomware, lab");
    await user.type(
      screen.getByLabelText(/initial investigation notes/i),
      "Initial triage note"
    );
    await user.click(submitBtn);

    expect(
      await screen.findByText("Unit Test Correlated Ransomware Signal")
    ).toBeInTheDocument();
    expect(screen.getAllByText(/INC-\d{4}-0043/).length).toBeGreaterThanOrEqual(1);
    expect(screen.getByRole("link", { name: /open case/i })).toBeInTheDocument();

    const saved = JSON.parse(
      window.localStorage.getItem(DEMO_INCIDENTS_STORAGE_KEY) ?? "[]"
    ) as Array<{ record: { is_synthetic: boolean; title: string } }>;
    expect(saved).toHaveLength(1);
    expect(saved[0].record.is_synthetic).toBe(true);
    expect(createIncidentApiMock).not.toHaveBeenCalled();
  });

  it("disables Create Incident and explains permissions for read-only Viewer role", async () => {
    mockAuthState.isDemoMode = false;
    mockAuthState.accessToken = "fake-token";
    mockAuthState.activeOrgId = "org-1";
    mockAuthState.activeRole = "viewer";

    fetchIncidentsApiMock.mockResolvedValue({ ok: true, data: [] });
    fetchIncidentMetricsApiMock.mockResolvedValue({
      ok: true,
      data: {
        total: 0,
        by_status: {},
        by_severity: {},
        simulated_containments_count: 0,
        pending_approvals_count: 0,
      },
    });
    fetchAlertsApiMock.mockResolvedValue({ ok: true, data: [] });
    fetchOrganizationMembersMock.mockResolvedValue({ ok: true, data: [] });
    fetchAssetsApiMock.mockResolvedValue({ ok: true, data: [] });

    render(<IncidentsPage />);

    const newBtn = await screen.findByRole("button", { name: /^create incident$/i });
    expect(newBtn).toBeDisabled();
    expect(screen.getByText(/Read-only Viewer role/i)).toBeInTheDocument();
  });

  it("shows explicit backend error and never mixes synthetic incidents in Live Mode", async () => {
    mockAuthState.isDemoMode = false;
    mockAuthState.accessToken = "fake-token";
    mockAuthState.activeOrgId = "org-1";
    mockAuthState.activeRole = null;

    fetchIncidentsApiMock.mockResolvedValue({
      ok: false,
      error: "Failed to fetch",
    });
    fetchIncidentMetricsApiMock.mockResolvedValue({
      ok: false,
      error: "Failed to fetch",
    });
    fetchAlertsApiMock.mockResolvedValue({ ok: false, error: "Failed to fetch" });
    fetchOrganizationMembersMock.mockResolvedValue({
      ok: false,
      error: "Failed to fetch",
    });
    fetchAssetsApiMock.mockResolvedValue({ ok: false, error: "Failed to fetch" });

    render(<IncidentsPage />);

    expect(await screen.findByText(/Backend Connection Error/i)).toBeInTheDocument();
    expect(screen.getByText(/API: Standby/i)).toBeInTheDocument();
    expect(
      screen.queryByText(PHASE5_DEMO_INCIDENTS[0].case_number)
    ).not.toBeInTheDocument();
  });
});
