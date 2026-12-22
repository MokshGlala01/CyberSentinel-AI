import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";

const pushMock = vi.fn();
const enterDemoModeMock = vi.fn();
const refreshAuthMock = vi.fn().mockResolvedValue(undefined);
const signInMock = vi.fn();
const signUpMock = vi.fn();
const toastSuccessMock = vi.fn();
const toastErrorMock = vi.fn();
const toastInfoMock = vi.fn();

let mockSupabaseEnabled = true;

vi.mock("next/navigation", () => ({
  useRouter: () => ({ push: pushMock, replace: vi.fn(), prefetch: vi.fn() }),
  useSearchParams: () => new URLSearchParams(),
  usePathname: () => "/login",
}));

vi.mock("sonner", () => ({
  toast: {
    success: (...args: unknown[]) => toastSuccessMock(...args),
    error: (...args: unknown[]) => toastErrorMock(...args),
    info: (...args: unknown[]) => toastInfoMock(...args),
  },
}));

vi.mock("@/components/auth/auth-context", () => ({
  useAuth: () => ({
    isSupabaseEnabled: mockSupabaseEnabled,
    isDemoMode: false,
    enterDemoMode: enterDemoModeMock,
    refreshAuth: refreshAuthMock,
  }),
}));

vi.mock("@/lib/supabase/client", () => ({
  createSupabaseBrowserClient: () =>
    mockSupabaseEnabled
      ? {
          auth: {
            signInWithPassword: signInMock,
            signUp: signUpMock,
          },
        }
      : null,
}));

import LoginPage from "@/app/login/page";
import RegisterPage from "@/app/register/page";

describe("Authentication Forms (Login & Registration)", () => {
  beforeEach(() => {
    mockSupabaseEnabled = true;
    pushMock.mockReset();
    enterDemoModeMock.mockReset();
    refreshAuthMock.mockReset().mockResolvedValue(undefined);
    signInMock.mockReset();
    signUpMock.mockReset();
    toastSuccessMock.mockReset();
    toastErrorMock.mockReset();
    toastInfoMock.mockReset();
  });

  it("shows validation errors when submitting an empty login form", async () => {
    const user = userEvent.setup();
    render(<LoginPage />);

    await user.click(screen.getByRole("button", { name: /sign in/i }));

    expect(await screen.findByText("Enter a valid operator email")).toBeInTheDocument();
    expect(
      await screen.findByText("Password must be at least 8 characters")
    ).toBeInTheDocument();
    expect(signInMock).not.toHaveBeenCalled();
  });

  it("authenticates via mocked Supabase Auth and redirects to /dashboard", async () => {
    signInMock.mockResolvedValueOnce({
      data: { user: { email: "analyst@cybersentinel.test" } },
      error: null,
    });
    const user = userEvent.setup();
    render(<LoginPage />);

    await user.type(
      screen.getByLabelText("Operator Email"),
      "analyst@cybersentinel.test"
    );
    await user.type(screen.getByLabelText("Password"), "StrongPass!123");
    await user.click(screen.getByRole("button", { name: /sign in/i }));

    await waitFor(() => {
      expect(signInMock).toHaveBeenCalledWith({
        email: "analyst@cybersentinel.test",
        password: "StrongPass!123",
      });
      expect(refreshAuthMock).toHaveBeenCalledTimes(1);
      expect(pushMock).toHaveBeenCalledWith("/dashboard");
    });
    expect(toastSuccessMock).toHaveBeenCalled();
  });

  it("surfaces authentication error from Supabase without redirecting", async () => {
    signInMock.mockResolvedValueOnce({
      data: { user: null },
      error: { message: "Invalid login credentials" },
    });
    const user = userEvent.setup();
    render(<LoginPage />);

    await user.type(screen.getByLabelText("Operator Email"), "bad@cybersentinel.test");
    await user.type(screen.getByLabelText("Password"), "WrongPass!123");
    await user.click(screen.getByRole("button", { name: /sign in/i }));

    await waitFor(() => {
      expect(toastErrorMock).toHaveBeenCalledWith("Authentication failed", {
        description: "Invalid login credentials",
      });
    });
    expect(pushMock).not.toHaveBeenCalled();
  });

  it("enters Demo Mode when clicking Continue in Demo Mode", async () => {
    const user = userEvent.setup();
    render(<LoginPage />);

    await user.click(screen.getByRole("button", { name: /continue in demo mode/i }));

    expect(enterDemoModeMock).toHaveBeenCalledTimes(1);
    expect(pushMock).toHaveBeenCalledWith("/dashboard");
  });

  it("validates mismatched passwords on the registration form", async () => {
    const user = userEvent.setup();
    render(<RegisterPage />);

    await user.type(screen.getByLabelText("Full Name"), "Meera Patel");
    await user.type(screen.getByLabelText("Work Email"), "meera@cybersentinel.test");
    await user.type(screen.getByLabelText("Password"), "SecurePass!123");
    await user.type(screen.getByLabelText("Confirm Password"), "DifferentPass!456");
    await user.click(screen.getByRole("button", { name: /create operator account/i }));

    expect(await screen.findByText("Passwords do not match")).toBeInTheDocument();
    expect(signUpMock).not.toHaveBeenCalled();
  });

  it("registers a new account via Supabase Auth and routes to verify-email", async () => {
    signUpMock.mockResolvedValueOnce({
      data: { session: null, user: { email: "meera@cybersentinel.test" } },
      error: null,
    });
    const user = userEvent.setup();
    render(<RegisterPage />);

    await user.type(screen.getByLabelText("Full Name"), "Meera Patel");
    await user.type(screen.getByLabelText("Work Email"), "meera@cybersentinel.test");
    await user.type(screen.getByLabelText("Password"), "SecurePass!123");
    await user.type(screen.getByLabelText("Confirm Password"), "SecurePass!123");
    await user.click(screen.getByRole("button", { name: /create operator account/i }));

    await waitFor(() => {
      expect(signUpMock).toHaveBeenCalledWith(
        expect.objectContaining({
          email: "meera@cybersentinel.test",
          password: "SecurePass!123",
        })
      );
      expect(pushMock).toHaveBeenCalledWith(
        "/auth/verify-email?email=meera%40cybersentinel.test"
      );
    });
  });
});
