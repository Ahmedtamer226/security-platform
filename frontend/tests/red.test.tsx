import { describe, expect, it } from "vitest";
import { fireEvent, render, screen } from "@testing-library/react";
import findingSample from "../../shared/fixtures/red/findings_sample.json";
import { Finding } from "../src/api/contracts/finding";
import type { RunRecord } from "../src/api/red";
import { FeedbackProvider } from "../src/design-system";
import { FindingDrawer, stripRow } from "../src/workspaces/red/FindingDrawer";
import { campaignEnd, domainRollup, engineResults, phaseSteps, planInfo, sarifBundle } from "../src/workspaces/red/derive";

const rec = (audit: RunRecord["audit"], status: RunRecord["status"] = "done"): RunRecord => ({
  run_id: "r1", status, live: true, no_llm: false, started_at: null, finished_at: null, audit, log_tail: [], campaign_run: null,
});

const AUDIT: RunRecord["audit"] = [
  { ts: "2026-12-21T14:23:44Z", action: "campaign.start", result: "ok" },
  { ts: "2026-12-21T14:23:55Z", action: "plan", result: "not_permutation", source: "fallback", n: 12 },
  { ts: "2026-12-21T14:24:41Z", action: "engine.run", target: "web_session", result: "ok", verified: 0, rejected: 4, weaknesses: 2 },
  { ts: "2026-12-21T14:24:51Z", action: "engine.run", target: "api_mobile", result: "ok", verified: 1, rejected: 0, weaknesses: 0 },
  { ts: "2026-12-21T14:24:51Z", action: "campaign.end", result: "ok", verified: 1, posted: 0, queued: 1, rejected: 0, weaknesses: 2 },
];

describe("red derivations (from real audit-line shapes)", () => {
  it("reads engine results and rolls them up per domain", () => {
    expect(engineResults(rec(AUDIT)).map((e) => [e.engine, e.verified, e.rejected, e.weaknesses])).toEqual([
      ["web_session", 0, 4, 2],
      ["api_mobile", 1, 0, 0],
    ]);
    const r = domainRollup([rec(AUDIT), rec(AUDIT)]);
    expect(r.web_session).toMatchObject({ runs: 2, rejected: 8, weaknesses: 4 });
    expect(r.llm).toMatchObject({ runs: 0, verified: 0 });
  });
  it("reports a rejected LLM plan as the deterministic fallback", () => {
    expect(planInfo(rec(AUDIT))).toEqual([{ source: "fallback", result: "not_permutation", hypotheses: 12, ts: "2026-12-21T14:23:55Z" }]);
  });
  it("reads campaign totals and is null when the campaign never ended", () => {
    expect(campaignEnd(rec(AUDIT))).toEqual({ verified: 1, weaknesses: 2, posted: 0, queued: 1, rejected: 0 });
    expect(campaignEnd(rec(AUDIT.slice(0, 2)))).toBeNull();
  });
  it("marks the failing phase of an errored run", () => {
    expect(phaseSteps(rec([], "error")).map((s) => s.state)).toEqual(["done", "fail", "todo", "todo"]);
    expect(phaseSteps(rec(AUDIT.slice(0, 1), "error")).map((s) => s.state)).toEqual(["done", "done", "fail", "todo"]);
    expect(phaseSteps(rec([], "recon")).map((s) => s.state)).toEqual(["done", "now", "todo", "todo"]);
  });
});

describe("finding drawer (shared/fixtures/red/findings_sample.json)", () => {
  const f = { ...Finding.parse(findingSample), run_id: "r1", export_state: "queued" as const };

  it("exports the contract payload unchanged and a SARIF 2.1.0 log", () => {
    expect(stripRow(f)).toEqual(Finding.parse(findingSample));
    const sarif = sarifBundle([f]);
    expect(sarif.version).toBe("2.1.0");
    expect(sarif.runs).toEqual(f.sarif.runs);
  });

  it("shows evidence, PoC steps and the chain", () => {
    render(<FeedbackProvider><FindingDrawer f={f} onClose={() => {}} /></FeedbackProvider>);
    expect(screen.getByRole("dialog")).toHaveTextContent(f.title);
    expect(screen.getByText(f.evidence.detail)).toBeInTheDocument();
    fireEvent.click(screen.getByRole("tab", { name: /PoC replay/ }));
    expect(screen.getAllByText(f.poc.steps[0]!.url).length).toBeGreaterThan(0);
    fireEvent.click(screen.getByRole("tab", { name: /Attack chain/ }));
    for (const c of f.chain_steps) expect(screen.getByText(c.description)).toBeInTheDocument();
  });
});

describe("run record schema", () => {
  it("accepts a run in progress (audit is null until the audit log exists)", async () => {
    const { RunRecord } = await import("../src/api/red");
    const r = RunRecord.parse({ run_id: "x", status: "recon", live: true, no_llm: true, started_at: "2026-12-21T16:47:00Z", finished_at: null, source: "api", campaign_run: null, audit: null, error: null, log_tail: [] });
    expect(r.audit).toEqual([]);
  });
});
