import { afterEach, describe, expect, it, vi } from "vitest";
vi.mock("../src/design-system/components/Chart", () => ({ Chart: () => null, Sparkline: () => null }));
import { act, cleanup, fireEvent, render, screen } from "@testing-library/react";
import { MemoryRouter } from "react-router";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import type { ColumnDef } from "@tanstack/react-table";
import { ApiError } from "../src/api/http";
import { ConfigProvider } from "../src/config/ConfigContext";
import { resolveConfig, type Mode } from "../src/config/config";
import { FeedbackProvider } from "../src/design-system";
import { AuthProvider, useAuth } from "../src/app/auth/AuthContext";
import { LivePortTable, useGrcRead, type GrcRead } from "../src/workspaces/grc/live";

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

// ---- LivePortTable state rendering (pure, no providers/fetch) ------------------------------------
type Row = { id: string };
const COLS: ColumnDef<Row, any>[] = [{ header: "ID", accessorKey: "id" }];
const q = (p: Partial<GrcRead<Row[]>>): GrcRead<Row[]> => ({ enabled: true, isLoading: false, data: undefined, error: null, httpStatus: null, ...p });
const base = { port: "grc.risks" as const, title: "Risks", columns: COLS, columnsHint: ["ID"], emptyTitle: "No rows yet.", what: "awaiting text" };

describe("LivePortTable states", () => {
  it("disabled (standalone / signed out) → awaiting backend, no table", () => {
    render(<LivePortTable {...base} query={q({ enabled: false })} />);
    expect(screen.getByText(/Awaiting backend integration/i)).toBeTruthy();
  });
  it("loading", () => {
    render(<LivePortTable {...base} query={q({ isLoading: true })} />);
    expect(screen.getByRole("status")).toBeTruthy();
  });
  it("empty", () => {
    render(<LivePortTable {...base} query={q({ data: [] })} />);
    expect(screen.getByText("No rows yet.")).toBeTruthy();
  });
  it("renders real rows", () => {
    render(<LivePortTable {...base} query={q({ data: [{ id: "ROW-1" }] })} />);
    expect(screen.getByText("ROW-1")).toBeTruthy();
  });
  it("403 → unauthorized", () => {
    render(<LivePortTable {...base} query={q({ error: new ApiError("f", 403, "forbidden"), httpStatus: 403 })} />);
    expect(screen.getByText(/Not authorized/i)).toBeTruthy();
  });
  it("other error → error state", () => {
    render(<LivePortTable {...base} query={q({ error: new ApiError("boom", 500), httpStatus: 500 })} />);
    expect(screen.getByText(/Could not load/i)).toBeTruthy();
  });
});

// ---- useGrcRead gating + bearer injection (with providers) --------------------------------------
const URLS = { red: "http://127.0.0.1:1", blue: "http://127.0.0.1:2", grc: "http://127.0.0.1:3" };

function mockGrc() {
  const fn = vi.fn((url: string, _init?: RequestInit) => {
    const u = String(url);
    if (u.endsWith("/auth/login")) return Promise.resolve(new Response(JSON.stringify({ access_token: "tok", token_type: "bearer", expires_at: "2099-01-01T00:00:00Z", user: { user_id: "u", username: "ciso", display_name: "C", role: "ciso", is_active: true } }), { status: 200 }));
    if (u.includes("/api/v1/risks")) return Promise.resolve(new Response(JSON.stringify({ items: [{ risk_id: "r1", asset_id: "a1", title: "T", stride: [], methodology: "m", inherent: {}, residual: {}, status: "open" }], total: 1 }), { status: 200 }));
    return Promise.reject(new TypeError("unexpected " + u));
  });
  vi.stubGlobal("fetch", fn);
  return fn;
}

function Harness() {
  const auth = useAuth();
  const r = useGrcRead<unknown[]>("grc.risks", "t", async (a) => (await a.risks()).items);
  return (
    <div>
      <button onClick={() => void auth.login("u", "p")}>login</button>
      <span data-testid="enabled">{String(r.enabled)}</span>
      <span data-testid="n">{r.data ? r.data.length : -1}</span>
    </div>
  );
}

function wrap(mode: Mode) {
  const cfg = resolveConfig({ mode, standalone: URLS, integrated: URLS, pollSeconds: 15 } as never, {}, mode === "integrated");
  return render(
    <MemoryRouter>
      <ConfigProvider value={cfg}>
        <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
          <FeedbackProvider>
            <AuthProvider>
              <Harness />
            </AuthProvider>
          </FeedbackProvider>
        </QueryClientProvider>
      </ConfigProvider>
    </MemoryRouter>,
  );
}

describe("useGrcRead gating", () => {
  it("standalone: disabled and never calls GRC", async () => {
    const fetchMock = mockGrc();
    wrap("standalone");
    await act(async () => { await new Promise((r) => setTimeout(r, 20)); });
    expect(screen.getByTestId("enabled").textContent).toBe("false");
    expect(fetchMock.mock.calls.filter((c) => String(c[0]).includes("/api/v1/risks"))).toEqual([]);
  });

  it("integrated + signed in: enabled, reads with the bearer and returns rows", async () => {
    const fetchMock = mockGrc();
    wrap("integrated");
    // anonymous first: disabled, no risks call
    expect(screen.getByTestId("enabled").textContent).toBe("false");
    await act(async () => {
      fireEvent.click(screen.getByText("login"));
      await new Promise((r) => setTimeout(r, 30));
    });
    expect(screen.getByTestId("enabled").textContent).toBe("true");
    expect(await screen.findByText("1")).toBeTruthy();
    const call = fetchMock.mock.calls.find((c) => String(c[0]).includes("/api/v1/risks"));
    expect(call).toBeTruthy();
    expect(((call![1] as RequestInit).headers as Record<string, string>).Authorization).toBe("Bearer tok");
  });
});
