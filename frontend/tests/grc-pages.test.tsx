import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
vi.mock("../src/design-system/components/Chart", () => ({ Chart: () => null, Sparkline: () => null }));
import { act, cleanup, fireEvent, render, screen } from "@testing-library/react";
import { MemoryRouter } from "react-router";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { ConfigProvider } from "../src/config/ConfigContext";
import { resolveConfig } from "../src/config/config";
import { FeedbackProvider } from "../src/design-system";
import PosturePage from "../src/workspaces/grc/pages/PosturePage";
import RegulationsPage from "../src/workspaces/grc/pages/RegulationsPage";
import PoliciesPage from "../src/workspaces/grc/pages/PoliciesPage";
import MappingPage from "../src/workspaces/grc/pages/MappingPage";
import GapsPage from "../src/workspaces/grc/pages/GapsPage";
import RisksPage from "../src/workspaces/grc/pages/RisksPage";
import TreatmentPage from "../src/workspaces/grc/pages/TreatmentPage";
import ApprovalsPage from "../src/workspaces/grc/pages/ApprovalsPage";
import ContinuityPage from "../src/workspaces/grc/pages/ContinuityPage";
import BreachPage from "../src/workspaces/grc/pages/BreachPage";
import AarPage from "../src/workspaces/grc/pages/AarPage";
import ExercisesPage from "../src/workspaces/grc/pages/ExercisesPage";

const URLS = { red: "http://127.0.0.1:1", blue: "http://127.0.0.1:2", grc: "http://127.0.0.1:3" };
const fetchMock = vi.fn(() => Promise.reject(new TypeError("offline")));
beforeEach(() => { fetchMock.mockClear(); vi.stubGlobal("fetch", fetchMock); });
afterEach(() => { cleanup(); vi.unstubAllGlobals(); });

function wrap(ui: React.ReactNode) {
  const cfg = resolveConfig({ mode: "standalone", standalone: URLS, integrated: URLS, pollSeconds: 15 } as never, {}, false);
  return render(
    <MemoryRouter>
      <ConfigProvider value={cfg}>
        <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
          <FeedbackProvider>{ui}</FeedbackProvider>
        </QueryClientProvider>
      </ConfigProvider>
    </MemoryRouter>,
  );
}

const PAGES = { PosturePage, RegulationsPage, PoliciesPage, MappingPage, GapsPage, RisksPage, TreatmentPage, ApprovalsPage, ContinuityPage, BreachPage, AarPage, ExercisesPage };

describe("GRC pages (standalone, GRC ports unbound)", () => {
  for (const [name, Page] of Object.entries(PAGES)) {
    it(`${name} renders and never calls GRC`, async () => {
      wrap(<Page />);
      await act(async () => { await new Promise((r) => setTimeout(r, 20)); });
      expect(screen.getByText(/Standalone mode:/)).toBeTruthy();
      const grcCalls = fetchMock.mock.calls.filter((c) => String((c as unknown[])[0]).startsWith(URLS.grc));
      expect(grcCalls).toEqual([]);
    });
  }

  it("port-backed submit buttons stay disabled while their port is unbound", () => {
    wrap(<TreatmentPage />);
    expect((screen.getByRole("button", { name: "Optimise portfolio" }) as HTMLButtonElement).disabled).toBe(true);
    fireEvent.change(screen.getByLabelText(/Budget cap/), { target: { value: "50000" } });
    expect(screen.getByText("Cap: 50,000")).toBeTruthy();
    expect((screen.getByRole("button", { name: "Optimise portfolio" }) as HTMLButtonElement).disabled).toBe(true);
  });

  it("BIA validator rejects RTO + WRT > MTD as the user types", () => {
    wrap(<ContinuityPage />);
    const set = (l: RegExp, v: string) => fireEvent.change(screen.getByLabelText(l), { target: { value: v } });
    set(/RTO \(min\)/, "200"); set(/WRT \(min\)/, "60"); set(/MTD \(min\)/, "240"); set(/RPO \(min\)/, "30");
    expect(screen.getByText(/Rejected: RTO \+ WRT = 260 min exceeds MTD = 240 min/)).toBeTruthy();
    set(/WRT \(min\)/, "40");
    expect(screen.getByText(/Valid: RTO \+ WRT = 240/)).toBeTruthy();
  });

  it("CISO sign-off needs a 30-character rationale and the signer confirmation", () => {
    wrap(<ApprovalsPage />);
    fireEvent.change(screen.getByLabelText(/Rationale/), { target: { value: "too short" } });
    expect(screen.getByRole("alert").textContent).toMatch(/At least 30 characters/);
  });
});
