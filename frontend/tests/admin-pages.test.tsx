import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
vi.mock("../src/design-system/components/Chart", () => ({ Chart: () => null, Sparkline: () => null }));
import { act, cleanup, fireEvent, render, screen } from "@testing-library/react";
import { MemoryRouter } from "react-router";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { ConfigProvider } from "../src/config/ConfigContext";
import { resolveConfig } from "../src/config/config";
import { FeedbackProvider } from "../src/design-system";
import AssetsPage from "../src/workspaces/admin/pages/AssetsPage";
import WorkspacesPage from "../src/workspaces/admin/pages/WorkspacesPage";
import AiGovernancePage from "../src/workspaces/admin/pages/AiGovernancePage";
import LlmPage from "../src/workspaces/admin/pages/LlmPage";
import HealthPage from "../src/workspaces/admin/pages/HealthPage";
import AuditPage from "../src/workspaces/admin/pages/AuditPage";
import SettingsPage from "../src/workspaces/admin/pages/SettingsPage";

const URLS = { red: "http://127.0.0.1:1", blue: "http://127.0.0.1:2", grc: "http://127.0.0.1:3" };
const fetchMock = vi.fn(() => Promise.reject(new TypeError("offline")));
beforeEach(() => { fetchMock.mockClear(); vi.stubGlobal("fetch", fetchMock); localStorage.clear(); });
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

const PAGES = { AssetsPage, WorkspacesPage, AiGovernancePage, LlmPage, HealthPage, AuditPage, SettingsPage };

describe("Admin pages (services offline, standalone)", () => {
  for (const [name, Page] of Object.entries(PAGES)) {
    it(`${name} renders and never calls GRC`, async () => {
      wrap(<Page />);
      await act(async () => { await new Promise((r) => setTimeout(r, 20)); });
      expect(document.body.textContent?.length).toBeGreaterThan(50);
      expect(fetchMock.mock.calls.filter((c) => String((c as unknown[])[0]).startsWith(URLS.grc))).toEqual([]);
    });
  }

  it("Settings blocks saving an analyst ID Blue would reject", () => {
    wrap(<SettingsPage />);
    fireEvent.change(screen.getByLabelText(/Analyst ID/), { target: { value: "Bad ID" } });
    expect(screen.getByRole("alert").textContent).toMatch(/Blue's rule/);
    expect((screen.getByRole("button", { name: /Save and reload/ }) as HTMLButtonElement).disabled).toBe(true);
    fireEvent.change(screen.getByLabelText(/Analyst ID/), { target: { value: "soc-lead.02" } });
    expect((screen.getByRole("button", { name: /Save and reload/ }) as HTMLButtonElement).disabled).toBe(false);
  });

  it("Workspaces lists the four SRS roles", () => {
    wrap(<WorkspacesPage />);
    for (const r of ["Red Operator", "SOC Analyst", "CISO / Risk Owner", "Administrator"]) expect(screen.getByText(r)).toBeTruthy();
  });
});
