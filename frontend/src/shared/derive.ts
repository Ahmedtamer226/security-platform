/**
 * Pure derivations from live service data. No defaults are invented: an input with no data
 * yields empty output, and the UI shows an empty state instead of a number.
 */
import type { Alert, Incident } from "../api/blue";
import type { FindingLite, RunRecord } from "../api/red";

export type Band = "critical" | "high" | "medium" | "low" | "none";
export const SEVERITIES = ["critical", "high", "medium", "low"] as const;
export const SEV_COLOR: Record<(typeof SEVERITIES)[number], string> = {
  critical: "#f0444f",
  high: "#f97316",
  medium: "#f5b423",
  low: "#3b82f6",
};

/** CVSS v3.1 qualitative rating scale. */
export function cvssBand(score: number): Band {
  if (score >= 9) return "critical";
  if (score >= 7) return "high";
  if (score >= 4) return "medium";
  if (score > 0) return "low";
  return "none";
}

export type CampaignTotals = { runs: number; verified: number; weaknesses: number; posted: number; queued: number; rejected: number };

export function campaignTotals(records: RunRecord[]): CampaignTotals {
  const t: CampaignTotals = { runs: 0, verified: 0, weaknesses: 0, posted: 0, queued: 0, rejected: 0 };
  for (const r of records) {
    if (r.status !== "done" || !r.campaign_run) continue;
    t.runs++;
    for (const a of r.campaign_run.assets) {
      t.verified += a.verified;
      t.weaknesses += a.weaknesses;
      t.posted += a.posted;
      t.queued += a.queued;
      t.rejected += a.rejected;
    }
  }
  return t;
}

/** Per-run verified+weakness counts, oldest first (sparkline). */
export function runSeries(records: RunRecord[]): number[] {
  return [...records]
    .filter((r) => r.status === "done" && r.campaign_run)
    .sort((a, b) => (a.started_at ?? "").localeCompare(b.started_at ?? ""))
    .map((r) => r.campaign_run!.assets.reduce((n, a) => n + a.verified + a.weaknesses, 0));
}

const alertTime = (a: Alert) => Date.parse(a.detected_at ?? a.first_seen ?? "");

/** Alerts bucketed by detection time into `n` equal windows across their real time span. */
export function bucketAlerts(alerts: Alert[], n = 12) {
  const times = alerts.map(alertTime).filter((t) => !Number.isNaN(t));
  if (!times.length) return null;
  const min = Math.min(...times);
  const max = Math.max(...times);
  const width = Math.max(60_000, (max - min) / Math.max(1, n - 1));
  const series: Record<(typeof SEVERITIES)[number], number[]> = {
    critical: Array(n).fill(0), high: Array(n).fill(0), medium: Array(n).fill(0), low: Array(n).fill(0),
  };
  for (const a of alerts) {
    const t = alertTime(a);
    if (Number.isNaN(t)) continue;
    const i = Math.min(n - 1, Math.floor((t - min) / width));
    series[a.severity][i]!++;
  }
  const labels = Array.from({ length: n }, (_, i) => new Date(min + i * width).toISOString().slice(11, 16));
  return { labels, series, from: new Date(min).toISOString(), to: new Date(max).toISOString() };
}

export function severityCounts(alerts: Alert[], findings: FindingLite[]) {
  const c = { critical: 0, high: 0, medium: 0, low: 0 };
  for (const a of alerts) c[a.severity]++;
  for (const f of findings) {
    const b = cvssBand(f.cvss_score);
    if (b !== "none") c[b]++;
  }
  return c;
}

/** Detection/finding names by frequency; the tail is folded into "Other". */
export function topAttackTypes(alerts: Alert[], findings: FindingLite[], k = 5) {
  const counts = new Map<string, { n: number; mitre: Set<string> }>();
  const add = (name: string, mitre: string[]) => {
    const e = counts.get(name) ?? { n: 0, mitre: new Set<string>() };
    e.n++;
    mitre.forEach((m) => e.mitre.add(m));
    counts.set(name, e);
  };
  alerts.forEach((a) => add(a.name, a.mitre_ids));
  findings.forEach((f) => add(f.poc?.vulnerability?.name ?? f.title, [f.mitre_attack_id]));
  const all = [...counts.entries()].sort((a, b) => b[1].n - a[1].n);
  const total = all.reduce((s, [, e]) => s + e.n, 0);
  const top = all.slice(0, k).map(([name, e]) => ({ name, count: e.n, mitre: [...e.mitre] }));
  const other = all.slice(k).reduce((s, [, e]) => s + e.n, 0);
  if (other) top.push({ name: "Other", count: other, mitre: [] });
  return { total, rows: top };
}

/** Mean of each containment KPI over the incidents that report it. */
export function kpiAverages(incidents: Incident[]) {
  const avg = (k: "mttd_sec" | "mttc_sec" | "mttr_sec") => {
    const v = incidents.map((i) => i.kpis[k]).filter((x): x is number => typeof x === "number");
    return { value: v.length ? v.reduce((a, b) => a + b, 0) / v.length : null, n: v.length };
  };
  return { mttd: avg("mttd_sec"), mttc: avg("mttc_sec"), mttr: avg("mttr_sec") };
}

export type Activity = {
  ts: string;
  source: "red" | "blue";
  actor: string;
  action: string;
  result: string;
  text: string;
  tone: "ok" | "bad" | "info" | "warn" | "critical" | "high" | "medium" | "low" | "slate";
};

/** Red operator audit + Blue incident history, newest first. */
export function activityFeed(records: RunRecord[], incidents: Incident[]): Activity[] {
  const out: Activity[] = [];
  for (const r of records) {
    for (const a of r.audit) {
      const res = a.result ?? "";
      const tone: Activity["tone"] = ["rejected", "error"].includes(res) ? "bad" : ["ok", "accepted"].includes(res) ? "info" : "slate";
      out.push({
        ts: a.ts, source: "red", actor: a.actor ?? "red-operator", action: a.action, result: res, tone,
        text: `${a.action}${a.target ? ` · ${a.target.slice(0, 18)}` : ""}`,
      });
    }
  }
  for (const i of incidents) {
    const head = i.alerts[0];
    for (const h of i.history) {
      const opened = h.action === "incident_opened";
      const tone: Activity["tone"] = opened
        ? (head?.severity ?? "slate")
        : /approve|execut|contain|resolv/.test(h.action) ? "ok" : /reject|rollback|fail/.test(h.action) ? "bad" : /pending|gate/.test(h.action) ? "warn" : "info";
      out.push({
        ts: h.ts, source: "blue", actor: h.actor ?? "blue", action: h.action, result: i.status, tone,
        text: `${head?.name ?? "incident"} on ${i.asset?.hostname ?? "?"}: ${h.action.replace(/_/g, " ")}`,
      });
    }
  }
  return out.filter((e) => e.ts).sort((a, b) => b.ts.localeCompare(a.ts));
}

export function fmtDuration(sec: number | null): string {
  if (sec === null) return "—";
  if (sec < 60) return `${Math.round(sec)}s`;
  if (sec < 3600) return `${Math.floor(sec / 60)}m ${Math.round(sec % 60)}s`;
  return `${Math.floor(sec / 3600)}h ${Math.round((sec % 3600) / 60)}m`;
}

export const hhmm = (ts: string) => ts.slice(11, 16);
export const dayTime = (ts: string | null | undefined) => (ts ? `${ts.slice(5, 10)} ${ts.slice(11, 16)}` : "—");
