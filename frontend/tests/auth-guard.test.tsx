import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
vi.mock("../src/design-system/components/Chart", () => ({ Chart: () => null, Sparkline: () => null }));
import { act, cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter } from "react-router";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { ConfigProvider } from "../src/config/ConfigContext";
import { resolveConfig, type Mode } from "../src/config/config";
import { FeedbackProvider } from "../src/design-system";
import { AuthProvider, useAuth } from "../src/app/auth/AuthContext";
import { GrcGuard } from "../src/app/auth/GrcGuard";

const URLS = { red: "http://127.0.0.1:1", blue: "http://127.0.0.1:2", grc: "http://127.0.0.1:3" };

/** Fetch double for the real /auth/* routes. No real backend, no persisted users. */
function mockAuth(opts: { loginStatus?: number; role?: string; expires?: string } = {}) {
  const { loginStatus = 200, role = "ciso", expires = "2099-01-01T00:00:00Z" } = opts;
  const user = { user_id: "u1", username: "tester", display_name: "Test User", role, is_active: true };
  const fn = vi.fn((url: string, init?: RequestInit) => {
    const u = String(url);
    const m = (init?.method ?? "GET").toUpperCase();
    if (u.endsWith("/auth/login") && m === "POST") {
      if (loginStatus !== 200)
        return Promise.resolve(new Response(JSON.stringify({ error: { code: "unauthorized", message: "Missing or invalid credentials" } }), { status: loginStatus }));
      return Promise.resolve(new Response(JSON.stringify({ access_token: "tok", token_type: "bearer", expires_at: expires, user }), { status: 200 }));
    }
    if (u.endsWith("/auth/logout") && m === "POST") return Promise.resolve(new Response(null, { status: 204 }));
    if (u.endsWith("/auth/me")) return Promise.resolve(new Response(JSON.stringify({ actor: "user:tester", role, kind: "human", user_id: "u1" }), { status: 200 }));
    return Promise.reject(new TypeError("unexpected fetch " + u));
  });
  vi.stubGlobal("fetch", fn);
  return fn;
}

function wrap(ui: React.ReactNode, mode: Mode = "integrated") {
  const cfg = resolveConfig({ mode, standalone: URLS, integrated: URLS, pollSeconds: 15 } as never, {}, mode === "integrated");
  return render(
    <MemoryRouter>
      <ConfigProvider value={cfg}>
        <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
          <FeedbackProvider>
            <AuthProvider>{ui}</AuthProvider>
          </FeedbackProvider>
        </QueryClientProvider>
      </ConfigProvider>
    </MemoryRouter>,
  );
}

const SECRET = "SECRET_GRC_PAGE_CONTENT";
const Child = () => <div>{SECRET}</div>;

/** Minimal probe to drive the auth context directly. */
function Probe() {
  const a = useAuth();
  return (
    <div>
      <span data-testid="status">{a.status}</span>
      <span data-testid="role">{a.role ?? "-"}</span>
      <span data-testid="err">{a.error ?? "-"}</span>
      <button onClick={() => void a.login("u", "p")}>do-login</button>
      <button onClick={() => void a.logout()}>do-logout</button>
      <button onClick={() => a.onAuthError(401)}>sim-401</button>
    </div>
  );
}

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

describe("GrcGuard gating", () => {
  // NB: a block body — returning mockAuth()'s fn would make vitest treat it as a teardown hook.
  beforeEach(() => {
    mockAuth();
  });

  it("standalone mode: shows the integrated-only notice, never the page, never calls GRC", async () => {
    const fetchMock = mockAuth();
    wrap(<GrcGuard><Child /></GrcGuard>, "standalone");
    expect(screen.getByText(/integrated mode only/i)).toBeTruthy();
    expect(screen.queryByText(SECRET)).toBeNull();
    expect(fetchMock.mock.calls.filter((c) => String(c[0]).startsWith(URLS.grc))).toEqual([]);
  });

  it("integrated + anonymous: shows the sign-in panel, not the page", () => {
    wrap(<GrcGuard><Child /></GrcGuard>);
    expect(screen.getByText(/Sign in to the GRC Hub/i)).toBeTruthy();
    expect(screen.getByRole("button", { name: /Sign in/i })).toBeTruthy();
    expect(screen.queryByText(SECRET)).toBeNull();
  });

  it("integrated + CISO login: renders the page", async () => {
    mockAuth({ role: "ciso" });
    wrap(<GrcGuard><Child /></GrcGuard>);
    fireEvent.change(screen.getByLabelText(/Username/i), { target: { value: "ciso.user" } });
    fireEvent.change(screen.getByLabelText(/Password/i), { target: { value: "pw" } });
    await act(async () => {
      fireEvent.click(screen.getByRole("button", { name: /Sign in/i }));
      await new Promise((r) => setTimeout(r, 20));
    });
    expect(await screen.findByText(SECRET)).toBeTruthy();
  });

  it("integrated + non-CISO login: shows unauthorized, not the page", async () => {
    mockAuth({ role: "soc_analyst" });
    wrap(<GrcGuard><Child /></GrcGuard>);
    fireEvent.change(screen.getByLabelText(/Username/i), { target: { value: "soc" } });
    fireEvent.change(screen.getByLabelText(/Password/i), { target: { value: "pw" } });
    await act(async () => {
      fireEvent.click(screen.getByRole("button", { name: /Sign in/i }));
      await new Promise((r) => setTimeout(r, 20));
    });
    expect(await screen.findByText(/Not authorized/i)).toBeTruthy();
    expect(screen.queryByText(SECRET)).toBeNull();
  });
});

describe("auth context lifecycle", () => {
  it("valid login moves to authed with the role", async () => {
    mockAuth({ role: "ciso" });
    wrap(<Probe />);
    await act(async () => {
      fireEvent.click(screen.getByText("do-login"));
      await new Promise((r) => setTimeout(r, 20));
    });
    expect(screen.getByTestId("status").textContent).toBe("authed");
    expect(screen.getByTestId("role").textContent).toBe("ciso");
  });

  it("invalid credentials stay anonymous with an error", async () => {
    mockAuth({ loginStatus: 401 });
    wrap(<Probe />);
    await act(async () => {
      fireEvent.click(screen.getByText("do-login"));
      await new Promise((r) => setTimeout(r, 20));
    });
    expect(screen.getByTestId("status").textContent).toBe("anon");
    expect(screen.getByTestId("err").textContent).toMatch(/Invalid username or password/i);
  });

  it("an expired session is cleared on arrival", async () => {
    mockAuth({ role: "ciso", expires: "2000-01-01T00:00:00Z" });
    wrap(<Probe />);
    await act(async () => {
      fireEvent.click(screen.getByText("do-login"));
      await new Promise((r) => setTimeout(r, 20));
    });
    expect(screen.getByTestId("status").textContent).toBe("anon");
    expect(screen.getByTestId("err").textContent).toMatch(/expired/i);
  });

  it("a 401 from a data call clears the session (onAuthError)", async () => {
    mockAuth({ role: "ciso" });
    wrap(<Probe />);
    await act(async () => {
      fireEvent.click(screen.getByText("do-login"));
      await new Promise((r) => setTimeout(r, 20));
    });
    expect(screen.getByTestId("status").textContent).toBe("authed");
    await act(async () => {
      fireEvent.click(screen.getByText("sim-401"));
    });
    expect(screen.getByTestId("status").textContent).toBe("anon");
    expect(screen.getByTestId("err").textContent).toMatch(/expired/i);
  });

  it("logout revokes server-side and clears local state", async () => {
    const fetchMock = mockAuth({ role: "ciso" });
    wrap(<Probe />);
    await act(async () => {
      fireEvent.click(screen.getByText("do-login"));
      await new Promise((r) => setTimeout(r, 20));
    });
    await act(async () => {
      fireEvent.click(screen.getByText("do-logout"));
      await new Promise((r) => setTimeout(r, 20));
    });
    expect(screen.getByTestId("status").textContent).toBe("anon");
    await waitFor(() => expect(fetchMock.mock.calls.some((c) => String(c[0]).endsWith("/auth/logout"))).toBe(true));
  });
});
