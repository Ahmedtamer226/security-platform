import type { AuditLine, RunRecord, RunSummary } from "../../api/red";
import type { Finding } from "../../api/contracts/finding";

/**
 * Pure derivations for the Red workspace. Everything here reads fields the Red run API
 * actually returns (run record, audit lines, Finding v1.0); nothing is estimated.
 */

/** The four attack engines of the campaign (red/src/red_team/campaign.py) and their SRS features. */
export const DOMAINS = [
  { engine: "web_session", label: "Web & session", srs: "M02-02", blurb: "Authenticated web flows, session handling, injection and access control" },
  { engine: "business_logic", label: "Business logic", srs: "M02-03", blurb: "Multi-step workflow abuse: price, quantity, state and ownership" },
  { engine: "llm", label: "LLM / ML endpoints", srs: "M02-04", blurb: "Direct and indirect prompt injection, system-prompt leakage and insecure-output handling against model endpoints" },
  { engine: "api_mobile", label: "Mobile & API", srs: "M02-05", blurb: "API object-level authorisation and mobile backend endpoints" },
] as const;
export type Engine = (typeof DOMAINS)[number]["engine"];

export type EngineResult = {
  engine: string;
  target: string | null;
  ts: string;
  result: string;
  verified: number;
  rejected: number;
  weaknesses: number;
};

const num = (v: unknown) => (typeof v === "number" && Number.isFinite(v) ? v : 0);

/** One row per `engine.run` audit line of a run. */
export function engineResults(record: RunRecord | undefined): EngineResult[] {
  return (record?.audit ?? [])
    .filter((a) => a.action === "engine.run")
    .map((a) => ({
      engine: String(a.target ?? "unknown"),
      target: (a.target as string | null) ?? null,
      ts: a.ts,
      result: a.result ?? "—",
      verified: num(a.verified),
      rejected: num(a.rejected),
      weaknesses: num(a.weaknesses),
    }));
}

export type DomainRollup = { engine: string; runs: number; verified: number; rejected: number; weaknesses: number; lastTs: string | null };

/** Totals per engine across many runs; engines never executed have runs = 0. */
export function domainRollup(records: RunRecord[]): Record<string, DomainRollup> {
  const out: Record<string, DomainRollup> = {};
  for (const d of DOMAINS) out[d.engine] = { engine: d.engine, runs: 0, verified: 0, rejected: 0, weaknesses: 0, lastTs: null };
  for (const r of records)
    for (const e of engineResults(r)) {
      const t = (out[e.engine] ??= { engine: e.engine, runs: 0, verified: 0, rejected: 0, weaknesses: 0, lastTs: null });
      t.runs += 1;
      t.verified += e.verified;
      t.rejected += e.rejected;
      t.weaknesses += e.weaknesses;
      if (!t.lastTs || e.ts > t.lastTs) t.lastTs = e.ts;
    }
  return out;
}

export type PlanInfo = { source: "llm" | "fallback" | "unknown"; result: string; hypotheses: number | null; ts: string };

/**
 * The A-03 planner's audit line. The planner is advisory: it only orders hypotheses, and an
 * answer that is not a valid permutation is rejected and the deterministic order is used.
 */
export function planInfo(record: RunRecord | undefined): PlanInfo[] {
  return (record?.audit ?? [])
    .filter((a: AuditLine) => a.action === "plan")
    .map((a) => ({
      source: a.source === "llm" ? "llm" : a.source === "fallback" ? "fallback" : "unknown",
      result: a.result ?? "—",
      hypotheses: typeof a.n === "number" ? a.n : null,
      ts: a.ts,
    }));
}

export const PLAN_RESULT_TEXT: Record<string, string> = {
  ok: "LLM order accepted (valid permutation)",
  not_permutation: "LLM answer was not a valid permutation: rejected, deterministic order used",
  disabled: "LLM disabled for this run (--no-llm): deterministic order used",
  timeout: "LLM timed out: deterministic order used",
  unreachable: "LLM unreachable: deterministic order used",
  invalid_json: "LLM answer was not valid JSON: rejected, deterministic order used",
  empty: "LLM returned nothing: deterministic order used",
};

export type Phase = "queued" | "recon" | "campaign" | "done" | "error";
const ORDER: Phase[] = ["queued", "recon", "campaign", "done"];

/** Stepper states for a run; an error marks the phase that was running as failed. */
export function phaseSteps(record: Pick<RunRecord, "status" | "audit" | "log_tail"> | undefined) {
  const labels = ["Queued", "Recon", "Campaign", "Done"];
  if (!record) return labels.map((label) => ({ label, state: "todo" as const }));
  if (record.status === "error") {
    const reachedCampaign = record.audit.some((a) => a.action === "campaign.start");
    const failAt = reachedCampaign ? 2 : 1;
    return labels.map((label, i) => ({ label, state: i < failAt ? ("done" as const) : i === failAt ? ("fail" as const) : ("todo" as const) }));
  }
  const at = ORDER.indexOf(record.status);
  return labels.map((label, i) => ({
    label,
    state: record.status === "done" ? ("done" as const) : i < at ? ("done" as const) : i === at ? ("now" as const) : ("todo" as const),
  }));
}

export function runDuration(r: Pick<RunSummary, "started_at" | "finished_at">): number | null {
  if (!r.started_at || !r.finished_at) return null;
  const s = (Date.parse(r.finished_at) - Date.parse(r.started_at)) / 1000;
  return Number.isFinite(s) && s >= 0 ? s : null;
}

/** Campaign totals of one run from its `campaign.end` audit line (null if the campaign never ended). */
export function campaignEnd(record: RunRecord | undefined) {
  const a = record?.audit.find((x) => x.action === "campaign.end");
  if (!a) return null;
  return { verified: num(a.verified), weaknesses: num(a.weaknesses), posted: num(a.posted), queued: num(a.queued), rejected: num(a.rejected) };
}

export type FindingRow = Finding & { run_id: string; export_state: "queued" | "rejected" };

/** SARIF 2.1.0 log for a set of findings: each finding already carries its own SARIF run. */
export function sarifBundle(findings: Finding[]) {
  return { version: "2.1.0", $schema: "https://json.schemastore.org/sarif-2.1.0.json", runs: findings.flatMap((f) => f.sarif.runs) };
}

/** Which host:port a URL names (for grouping recon endpoints). */
export function originOf(url: string): string {
  try {
    return new URL(url).host;
  } catch {
    return url;
  }
}
