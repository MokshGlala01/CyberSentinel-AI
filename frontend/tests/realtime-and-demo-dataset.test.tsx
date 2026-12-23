import { StrictMode } from "react";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";

const channelCalls: Array<{
  topic: string;
  onCalls: number;
  subscribeCalls: number;
  subscribedBeforeOn: boolean;
}> = [];
const removeChannelMock = vi.fn().mockResolvedValue("ok");
let shouldThrowOnSubscribe = false;

vi.mock("@/lib/supabase/client", () => ({
  createSupabaseBrowserClient: () => ({
    channel: (topic: string) => {
      const record = {
        topic,
        onCalls: 0,
        subscribeCalls: 0,
        subscribedBeforeOn: false,
      };
      channelCalls.push(record);
      const ch = {
        on: () => {
          if (record.subscribeCalls > 0) {
            record.subscribedBeforeOn = true;
            throw new Error(
              `cannot add postgres_changes callbacks for realtime:${topic} after subscribe()`
            );
          }
          record.onCalls += 1;
          return ch;
        },
        subscribe: (cb?: (status: string, err?: Error) => void) => {
          record.subscribeCalls += 1;
          if (shouldThrowOnSubscribe) {
            throw new Error("Simulated Realtime outage");
          }
          cb?.("SUBSCRIBED");
          return ch;
        },
      };
      return ch;
    },
    removeChannel: (...args: unknown[]) => removeChannelMock(...args),
  }),
}));

const mockAuth = {
  user: { id: "u-1" } as { id: string } | null,
  accessToken: "jwt-tok" as string | null,
  activeOrgId: "org-123" as string | null,
  activeRole: "administrator" as "administrator" | "soc_analyst" | "viewer" | null,
  isDemoMode: false,
};

const fetchDemoDatasetStatusApiMock = vi.fn();
const seedFullDemoDatasetApiMock = vi.fn();
const resetFullDemoDatasetApiMock = vi.fn();

vi.mock("@/components/auth/auth-context", () => ({
  useAuth: () => mockAuth,
}));

vi.mock("sonner", () => ({
  toast: { success: vi.fn(), error: vi.fn(), info: vi.fn(), warning: vi.fn() },
}));

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  return {
    ...actual,
    fetchDemoDatasetStatusApi: (...args: unknown[]) =>
      fetchDemoDatasetStatusApiMock(...args),
    seedFullDemoDatasetApi: (...args: unknown[]) => seedFullDemoDatasetApiMock(...args),
    resetFullDemoDatasetApi: (...args: unknown[]) => resetFullDemoDatasetApiMock(...args),
  };
});

import { DemoDatasetPanel } from "@/components/dashboard/demo-dataset-panel";
import { RealtimeSocProvider } from "@/components/providers/realtime-soc-provider";
import { useRealtimeSoc } from "@/hooks/use-realtime-soc";

function Consumer({ label }: { label: string }) {
  const rt = useRealtimeSoc();
  return (
    <div data-testid={label}>
      {rt.status}:{rt.errorMessage ?? "ok"}
    </div>
  );
}

describe("Centralized RealtimeSocProvider & DemoDatasetPanel", () => {
  beforeEach(() => {
    channelCalls.length = 0;
    removeChannelMock.mockClear();
    shouldThrowOnSubscribe = false;
    mockAuth.user = { id: "u-1" };
    mockAuth.accessToken = "jwt-tok";
    mockAuth.activeOrgId = "org-123";
    mockAuth.activeRole = "administrator";
    mockAuth.isDemoMode = false;
    fetchDemoDatasetStatusApiMock.mockReset();
    seedFullDemoDatasetApiMock.mockReset();
    resetFullDemoDatasetApiMock.mockReset();
  });

  it("shares a single organization channel across multiple consumers and cleans up in StrictMode", async () => {
    const { unmount } = render(
      <StrictMode>
        <RealtimeSocProvider>
          <Consumer label="header" />
          <Consumer label="overview" />
        </RealtimeSocProvider>
      </StrictMode>
    );

    await waitFor(() => {
      expect(screen.getByTestId("header").textContent).toBe("subscribed:ok");
      expect(screen.getByTestId("overview").textContent).toBe("subscribed:ok");
    });

    // StrictMode mounts/unmounts/remounts once -> unique topic per mount, zero post-subscribe callbacks
    for (const c of channelCalls) {
      expect(c.subscribedBeforeOn).toBe(false);
      expect(c.onCalls).toBe(3);
      expect(c.subscribeCalls).toBe(1);
    }
    const topics = new Set(channelCalls.map((c) => c.topic));
    expect(topics.size).toBe(channelCalls.length);

    unmount();
    expect(removeChannelMock).toHaveBeenCalled();
  });

  it("degrades gracefully without crashing when Realtime subscribe throws", async () => {
    shouldThrowOnSubscribe = true;

    render(
      <RealtimeSocProvider>
        <Consumer label="overview" />
      </RealtimeSocProvider>
    );

    await waitFor(() => {
      expect(screen.getByTestId("overview").textContent).toContain(
        "error:Simulated Realtime outage"
      );
    });
  });

  it("loads and resets isolated synthetic data with confirmation for administrators", async () => {
    const user = userEvent.setup();
    const emptyStatus = {
      organization_id: "org-123",
      has_synthetic_data: false,
      synthetic_total: 0,
      live_total: 2,
      synthetic_counts: { security_events: 0, incidents: 0 },
      live_counts: { security_events: 2 },
      reserved_ip_ranges: ["192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24"],
    };
    const seededStatus = {
      ...emptyStatus,
      has_synthetic_data: true,
      synthetic_total: 356,
      synthetic_counts: { security_events: 220, incidents: 12 },
    };

    fetchDemoDatasetStatusApiMock.mockResolvedValue({ ok: true, data: emptyStatus });
    seedFullDemoDatasetApiMock.mockResolvedValue({
      ok: true,
      data: { inserted_counts: { security_events: 220 }, status: seededStatus },
    });
    resetFullDemoDatasetApiMock.mockResolvedValue({
      ok: true,
      data: {
        removed_counts: { security_events: 220 },
        immutable_audit_logs_preserved: true,
        status: emptyStatus,
      },
    });

    render(<DemoDatasetPanel />);

    await user.click(await screen.findByRole("button", { name: /load demo dataset/i }));
    await waitFor(() => {
      expect(seedFullDemoDatasetApiMock).toHaveBeenCalledWith("jwt-tok", "org-123");
    });

    expect(await screen.findByText(/Synthetic Total: 356/i)).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: /reset synthetic data/i }));
    await user.click(await screen.findByRole("button", { name: /confirm reset/i }));
    await waitFor(() => {
      expect(resetFullDemoDatasetApiMock).toHaveBeenCalledWith("jwt-tok", "org-123");
    });
  });

  it("disables Load Demo Dataset for non-administrators", async () => {
    mockAuth.activeRole = "viewer";
    fetchDemoDatasetStatusApiMock.mockResolvedValue({
      ok: true,
      data: {
        organization_id: "org-123",
        has_synthetic_data: false,
        synthetic_total: 0,
        live_total: 0,
        synthetic_counts: {},
        live_counts: {},
        reserved_ip_ranges: ["192.0.2.0/24"],
      },
    });

    render(<DemoDatasetPanel />);

    const btn = await screen.findByRole("button", { name: /load demo dataset/i });
    expect(btn).toBeDisabled();
    expect(
      screen.getByText(/Administrator permissions are required/i)
    ).toBeInTheDocument();
  });
});
