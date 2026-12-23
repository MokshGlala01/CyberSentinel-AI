import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";

const pushMock = vi.fn();
const refreshAuthMock = vi.fn().mockResolvedValue(undefined);
const switchToDemoModeMock = vi.fn().mockResolvedValue(undefined);
const fetchMyInvitationsApiMock = vi.fn();
const acceptInvitationApiMock = vi.fn();
const createOrganizationApiMock = vi.fn();
const fetchIncidentsApiMock = vi.fn();
const fetchIncidentMetricsApiMock = vi.fn();
const fetchAlertsApiMock = vi.fn();
const fetchOrganizationMembersMock = vi.fn();
const fetchAssetsApiMock = vi.fn();

const mockAuth = {
  user: { id: "u-1" } as { id: string } | null,
  accessToken: "jwt-token" as string | null,
  displayEmail: "newuser@example.test",
  activeOrgId: null as string | null,
  activeRole: null as "administrator" | "soc_analyst" | "viewer" | null,
  memberships: [] as Array<{
    organization_id: string;
    organization_name: string;
    organization_slug: string;
    role: "administrator" | "soc_analyst" | "viewer";
  }>,
  isDemoMode: false,
  backendStatus: "no_organization",
  backendError: "User does not belong to any organization." as string | null,
  refreshAuth: refreshAuthMock,
  switchToDemoMode: switchToDemoModeMock,
};

vi.mock("next/navigation", () => ({
  useRouter: () => ({ push: pushMock, replace: vi.fn() }),
  useSearchParams: () => new URLSearchParams(),
  usePathname: () => "/dashboard/onboarding",
}));

vi.mock("sonner", () => ({
  toast: { success: vi.fn(), error: vi.fn(), info: vi.fn() },
}));

vi.mock("@/components/auth/auth-context", () => ({
  useAuth: () => mockAuth,
}));

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  return {
    ...actual,
    fetchMyInvitationsApi: (...args: unknown[]) => fetchMyInvitationsApiMock(...args),
    acceptInvitationApi: (...args: unknown[]) => acceptInvitationApiMock(...args),
    createOrganizationApi: (...args: unknown[]) => createOrganizationApiMock(...args),
    fetchIncidentsApi: (...args: unknown[]) => fetchIncidentsApiMock(...args),
    fetchIncidentMetricsApi: (...args: unknown[]) => fetchIncidentMetricsApiMock(...args),
    fetchAlertsApi: (...args: unknown[]) => fetchAlertsApiMock(...args),
    fetchOrganizationMembers: (...args: unknown[]) =>
      fetchOrganizationMembersMock(...args),
    fetchAssetsApi: (...args: unknown[]) => fetchAssetsApiMock(...args),
  };
});

import IncidentsPage from "@/app/dashboard/incidents/page";
import OrganizationOnboardingPage from "@/app/dashboard/onboarding/page";
import { DemoModeBanner } from "@/components/demo-mode-banner";

describe("Organization Onboarding & Missing Membership Messaging", () => {
  beforeEach(() => {
    pushMock.mockReset();
    refreshAuthMock.mockReset();
    switchToDemoModeMock.mockReset();
    fetchMyInvitationsApiMock.mockReset();
    acceptInvitationApiMock.mockReset();
    createOrganizationApiMock.mockReset();
    fetchIncidentsApiMock.mockReset();
    fetchIncidentMetricsApiMock.mockReset();
    fetchAlertsApiMock.mockReset();
    fetchOrganizationMembersMock.mockReset();
    fetchAssetsApiMock.mockReset();

    mockAuth.user = { id: "u-1" };
    mockAuth.accessToken = "jwt-token";
    mockAuth.activeOrgId = null;
    mockAuth.activeRole = null;
    mockAuth.memberships = [];
    mockAuth.isDemoMode = false;
    mockAuth.backendStatus = "no_organization";
    mockAuth.backendError = "User does not belong to any organization.";
  });

  it("shows Organization Membership Required (never API Standby/CORS or Demo Mode) in DemoModeBanner", () => {
    render(<DemoModeBanner />);

    expect(screen.getByText(/Organization Membership Required:/i)).toBeInTheDocument();
    expect(screen.getByText(/FastAPI API is connected/i)).toBeInTheDocument();
    expect(screen.queryByText(/API Unreachable/i)).not.toBeInTheDocument();
    expect(screen.queryByText(/Demo Mode Active:/i)).not.toBeInTheDocument();
    expect(screen.getByRole("link", { name: /set up organization/i })).toHaveAttribute(
      "href",
      "/dashboard/onboarding"
    );
  });

  it("shows onboarding guidance instead of Backend Connection Error or API Standby on Incidents page", async () => {
    fetchIncidentsApiMock.mockResolvedValue({
      ok: false,
      error: "User does not belong to any organization.",
    });
    fetchIncidentMetricsApiMock.mockResolvedValue({
      ok: false,
      error: "User does not belong to any organization.",
    });
    fetchAlertsApiMock.mockResolvedValue({ ok: false, error: "no org" });
    fetchOrganizationMembersMock.mockResolvedValue({ ok: false, error: "no org" });
    fetchAssetsApiMock.mockResolvedValue({ ok: false, error: "no org" });

    render(<IncidentsPage />);

    const btn = await screen.findByRole("button", { name: /^create incident$/i });
    expect(btn).toBeDisabled();
    expect(screen.getByText(/FastAPI API is connected/i)).toBeInTheDocument();
    expect(screen.queryByText(/Backend Connection Error:/i)).not.toBeInTheDocument();
    expect(screen.queryByText(/API: Standby/i)).not.toBeInTheDocument();
    expect(screen.getByRole("link", { name: /set up organization/i })).toHaveAttribute(
      "href",
      "/dashboard/onboarding"
    );
  });

  it("accepts a pending email-bound invitation and creates an isolated workspace", async () => {
    const user = userEvent.setup();
    fetchMyInvitationsApiMock.mockResolvedValue({
      ok: true,
      data: [
        {
          id: "inv-1",
          organization_id: "org-a",
          organization_name: "CyberSentinel Lab",
          organization_slug: "cybersentinel-lab",
          email: "newuser@example.test",
          role: "soc_analyst",
          status: "pending",
          expires_at: "2027-01-01T00:00:00Z",
          created_at: "2026-12-23T00:00:00Z",
        },
      ],
    });
    acceptInvitationApiMock.mockResolvedValue({
      ok: true,
      data: {
        membership_id: "m-1",
        user_id: "u-1",
        email: "newuser@example.test",
        full_name: "New User",
        role: "soc_analyst",
        joined_at: "2026-12-23T00:00:00Z",
      },
    });
    createOrganizationApiMock.mockResolvedValue({
      ok: true,
      data: {
        organization_id: "org-new",
        organization_name: "Acme Lab",
        organization_slug: "acme-lab",
        plan_tier: "starter",
        role: "administrator",
        created_at: "2026-12-23T00:00:00Z",
      },
    });

    render(<OrganizationOnboardingPage />);

    expect(await screen.findByText("CyberSentinel Lab")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: /accept invitation/i }));
    await waitFor(() => {
      expect(acceptInvitationApiMock).toHaveBeenCalledWith("jwt-token", {
        invitation_id: "inv-1",
      });
    });
    expect(refreshAuthMock).toHaveBeenCalled();

    await user.type(screen.getByLabelText(/organization name/i), "Acme Lab");
    await user.click(screen.getByRole("button", { name: /create isolated workspace/i }));
    await waitFor(() => {
      expect(createOrganizationApiMock).toHaveBeenCalledWith("jwt-token", {
        name: "Acme Lab",
        slug: "acme-lab",
      });
    });
  });
});
