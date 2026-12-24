import { describe, expect, it } from "vitest";
import {
  activityFeed, bucketAlerts, campaignTotals, cvssBand, fmtDuration, kpiAverages, runSeries, severityCounts, topAttackTypes,
} from "../src/shared/derive";
import type { Alert, Incident } from "../src/api/blue";
import type { FindingLite, RunRecord } from "../src/api/red";

const alert = (o: Partial<Alert>): Alert =>
  ({ alert_id: "a", name: "Password spraying", severity: "high", confidence: 0.9, mitre_ids: ["T1110.003"], detection_sources: [], detected_at: "2026-12-21T08:00:00Z", ...o }) as Alert;
const run = (o: Partial<RunRecord>): RunRecord =>
  ({ run_id: "r", status: "done", live: true, no_llm: true, started_at: "2026-12-21T10:00:00Z", finished_at: null, audit: [], log_tail: [],
     campaign_run: { assets: [{ asset_id: "x", plan_source: "fallback", verified: 1, weaknesses: 2, posted: 0, queued: 1, rejected: 0, errors: 0 }] }, ...o }) as RunRecord;
const finding = (score: number): FindingLite => ({ finding_id: "f", title: "Reflected XSS", cvss_score: score, cwe: "CWE-79", mitre_attack_id: "T1059.007" });

describe("cvssBand", () => {
  it("follows the CVSS v3.1 rating scale", () => {
    expect([9.8, 9, 8.9, 7, 6.1, 4, 3.9, 0.1, 0].map(cvssBand)).toEqual(["critical", "critical", "high", "high", "medium", "medium", "low", "low", "none"]);
  });
});

describe("campaignTotals / runSeries", () => {
  it("counts only finished runs with a campaign result", () => {
    const t = campaignTotals([run({}), run({ status: "error", campaign_run: null }), run({})]);
    expect(t).toEqual({ runs: 2, verified: 2, weaknesses: 4, posted: 0, queued: 2, rejected: 0 });
  });
  it("orders the series oldest first", () => {
    const s = runSeries([run({ started_at: "2026-12-21T12:00:00Z" }), run({ started_at: "2026-12-21T09:00:00Z", campaign_run: { assets: [] } })]);
    expect(s).toEqual([0, 3]);
  });
});

describe("bucketAlerts", () => {
  it("returns null with no alerts (no invented series)", () => {
    expect(bucketAlerts([])).toBeNull();
  });
  it("puts every alert in exactly one bucket", () => {
    const b = bucketAlerts([alert({}), alert({ severity: "critical", detected_at: "2026-12-21T08:30:00Z" }), alert({ severity: "low", detected_at: "2026-12-21T09:00:00Z" })], 4)!;
    const total = Object.values(b.series).flat().reduce((a, x) => a + x, 0);
    expect(total).toBe(3);
    expect(b.series.critical.reduce((a, x) => a + x, 0)).toBe(1);
    expect(b.labels).toHaveLength(4);
  });
});

describe("severityCounts / topAttackTypes", () => {
  it("combines Blue alerts with Red findings by CVSS band", () => {
    expect(severityCounts([alert({}), alert({ severity: "critical" })], [finding(6.1), finding(0)])).toEqual({ critical: 1, high: 1, medium: 1, low: 0 });
  });
  it("folds the tail into Other and keeps MITRE ids", () => {
    const names = ["a", "a", "b", "c", "d", "e", "f"].map((n) => alert({ name: n }));
    const t = topAttackTypes(names, [], 3);
    expect(t.total).toBe(7);
    expect(t.rows.map((r) => r.name)).toEqual(["a", "b", "c", "Other"]);
    expect(t.rows[3]!.count).toBe(3);
    expect(t.rows[0]!.mitre).toEqual(["T1110.003"]);
  });
});

describe("kpiAverages", () => {
  it("averages only incidents that report the KPI", () => {
    const inc = [{ kpis: { mttd_sec: 10, mttc_sec: null, mttr_sec: null } }, { kpis: { mttd_sec: 30, mttc_sec: 60 } }] as unknown as Incident[];
    expect(kpiAverages(inc)).toEqual({ mttd: { value: 20, n: 2 }, mttc: { value: 60, n: 1 }, mttr: { value: null, n: 0 } });
  });
});

describe("activityFeed", () => {
  it("merges Red audit and Blue history newest first", () => {
    const rec = run({ audit: [{ ts: "2026-12-21T10:00:00Z", action: "campaign.start", result: "ok" }] });
    const inc = [{ incident_id: "i", status: "pending_approval", alerts: [alert({})], asset: { hostname: "DC01" }, kpis: {}, related_finding_ids: [],
      history: [{ ts: "2026-12-21T11:00:00Z", actor: "blue-soar", action: "gate_pending_approval" }] }] as unknown as Incident[];
    const f = activityFeed([rec], inc);
    expect(f.map((e) => e.source)).toEqual(["blue", "red"]);
    expect(f[0]!.tone).toBe("warn");
  });
});

describe("fmtDuration", () => {
  it("formats seconds", () => {
    expect([null, 29, 125, 3720].map(fmtDuration)).toEqual(["—", "29s", "2m 5s", "1h 2m"]);
  });
});
