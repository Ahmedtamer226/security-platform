import { describe, expect, it } from "vitest";
import { observedAssets, plannerOutcomes, validateSettings, type SettingsForm } from "../src/workspaces/admin/derive";

const blank: SettingsForm = { mode: "", red: "", blue: "", grc: "", analystId: "", analystToken: "", serviceToken: "", userName: "" };

describe("settings validation", () => {
  it("empty form stores no overrides", () => {
    expect(validateSettings(blank)).toEqual({ errors: {}, overrides: {} });
  });
  it("rejects non-http URLs and analyst IDs Blue would refuse", () => {
    const r = validateSettings({ ...blank, red: "ftp://x", blue: "nonsense", analystId: "Bad ID" });
    expect(Object.keys(r.errors).sort()).toEqual(["analystId", "blue", "red"]);
    expect(r.overrides).toBeNull();
  });
  it("keeps only filled fields, trimmed", () => {
    const r = validateSettings({ ...blank, mode: "standalone", red: " http://127.0.0.1:8912 ", analystId: "soc-lead.02" });
    expect(r.overrides).toEqual({ mode: "standalone", red: "http://127.0.0.1:8912", analystId: "soc-lead.02" });
  });
});

describe("planner outcomes (A-03)", () => {
  it("counts llm vs fallback and each result", () => {
    const rec = (plans: { source: string; result: string }[]) => ({ audit: plans.map((p) => ({ action: "plan", ...p })) }) as never;
    const r = plannerOutcomes([rec([{ source: "llm", result: "ok" }]), rec([{ source: "fallback", result: "not_permutation" }, { source: "fallback", result: "timeout" }])]);
    expect(r).toMatchObject({ llm: 1, fallback: 2, total: 3 });
    expect(Object.fromEntries(r.byResult)).toEqual({ ok: 1, not_permutation: 1, timeout: 1 });
  });
});

describe("observed assets", () => {
  it("merges alerts, incidents and findings per asset and sorts by tier", () => {
    const al = [{ asset: { asset_id: "a2", hostname: "web01", criticality_tier: 3 } }, { asset: { asset_id: "a1", hostname: "dc01", criticality_tier: 1 } }] as never;
    const inc = [{ asset: { asset_id: "a1", hostname: "dc01", criticality_tier: 1 } }] as never;
    const r = observedAssets(al, inc, ["a2", "a3"]);
    expect(r.map((a) => [a.asset_id, a.alerts, a.incidents, a.findings])).toEqual([["a1", 1, 1, 0], ["a2", 1, 0, 1], ["a3", 0, 0, 1]]);
  });
});
