import crypto from "node:crypto";
import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";

const toastSuccessMock = vi.fn();

vi.mock("next/navigation", () => ({
  useRouter: () => ({ push: vi.fn(), replace: vi.fn() }),
  useSearchParams: () => new URLSearchParams(),
  usePathname: () => "/dashboard/evidence",
}));

vi.mock("sonner", () => ({
  toast: {
    success: (...args: unknown[]) => toastSuccessMock(...args),
    error: vi.fn(),
    info: vi.fn(),
  },
}));

vi.mock("@/components/auth/auth-context", () => ({
  useAuth: () => ({
    accessToken: null,
    activeOrgId: null,
    activeRole: "soc_analyst",
    isDemoMode: true,
    user: null,
    displayName: "Demo Analyst",
  }),
}));

import EvidencePage from "@/app/dashboard/evidence/page";
import { PHASE6_DEMO_EVIDENCE } from "@/data/phase6-demo-data";

const SHA256_HEX_REGEX = /^[a-f0-9]{64}$/;

function validateSha256Hex(digest: string): boolean {
  return SHA256_HEX_REGEX.test(digest.trim().toLowerCase());
}

describe("Digital Forensic Evidence Interface & SHA-256 Validation", () => {
  it("validates SHA-256 hex digests and detects tampered evidence bytes", () => {
    const original = Buffer.from(
      "CyberSentinel AI Digital Forensic Test Evidence",
      "utf-8"
    );
    const tampered = Buffer.from(
      "CyberSentinel AI Digital Forensic Test EvidencX",
      "utf-8"
    );

    const originalHash = crypto.createHash("sha256").update(original).digest("hex");
    const recomputedMatch = crypto.createHash("sha256").update(original).digest("hex");
    const tamperedHash = crypto.createHash("sha256").update(tampered).digest("hex");

    expect(validateSha256Hex(originalHash)).toBe(true);
    expect(validateSha256Hex("not-a-sha256-hash")).toBe(false);
    expect(validateSha256Hex(originalHash.slice(0, 63))).toBe(false);
    expect(recomputedMatch).toBe(originalHash);
    expect(tamperedHash).not.toBe(originalHash);
  });

  it("validates every seeded forensic evidence artifact has a valid SHA-256 digest", () => {
    expect(PHASE6_DEMO_EVIDENCE.length).toBeGreaterThan(0);
    for (const item of PHASE6_DEMO_EVIDENCE) {
      expect(validateSha256Hex(item.sha256_hash ?? "")).toBe(true);
    }
  });

  it("renders academic prototype disclaimer, evidence table, and filters artifacts", async () => {
    const user = userEvent.setup();
    render(<EvidencePage />);

    expect(
      await screen.findByText(
        /Academic Prototype Notice: CyberSentinel AI provides tamper-evident SHA-256 verification/i
      )
    ).toBeInTheDocument();
    expect(
      screen.getByText(PHASE6_DEMO_EVIDENCE[0].original_filename)
    ).toBeInTheDocument();

    const searchInput = screen.getByPlaceholderText(/search filename or sha-256/i);
    await user.type(searchInput, "NON_EXISTENT_ARTIFACT_999");

    expect(
      screen.queryByText(PHASE6_DEMO_EVIDENCE[0].original_filename)
    ).not.toBeInTheDocument();
  });
});
