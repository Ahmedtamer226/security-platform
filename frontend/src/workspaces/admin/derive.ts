import type { Alert, Incident } from "../../api/blue";
import type { RunRecord } from "../../api/red";
import type { Overrides } from "../../config/config";

/** Blue's analyst_id rule (api.py): lower-case, 3-64 chars. Checked here so a bad ID never reaches Blue. */
export const ANALYST_ID = /^[a-z0-9][a-z0-9._-]{2,63}$/;

export type SettingsForm = { mode: "" | "auto" | "standalone" | "integrated"; red: string; blue: string; grc: string; analystId: string; analystToken: string; serviceToken: string; userName: string };

const isHttpUrl = (v: string) => {
  try {
    const u = new URL(v);
    return u.protocol === "http:" || u.protocol === "https:";
  } catch {
    return false;
  }
};

/** Validate the Settings form; empty fields mean "use config.json". Returns the overrides to store. */
export function validateSettings(f: SettingsForm): { errors: Partial<Record<keyof SettingsForm, string>>; overrides: Overrides | null } {
  const errors: Partial<Record<keyof SettingsForm, string>> = {};
  for (const k of ["red", "blue", "grc"] as const) if (f[k].trim() && !isHttpUrl(f[k].trim())) errors[k] = "An http:// or https:// URL";
  if (f.analystId.trim() && !ANALYST_ID.test(f.analystId.trim())) errors.analystId = "3–64 chars: a-z 0-9 . _ - (Blue's rule)";
  if (f.userName.length > 0 && !f.userName.trim()) errors.userName = "Cannot be blank";
  if (Object.keys(errors).length) return { errors, overrides: null };
  const o: Overrides = {};
  if (f.mode) o.mode = f.mode;
  for (const k of ["red", "blue", "grc"] as const) if (f[k].trim()) o[k] = f[k].trim();
  if (f.analystId.trim()) o.analystId = f.analystId.trim();
  if (f.analystToken) o.analystToken = f.analystToken;
  if (f.serviceToken) o.serviceToken = f.serviceToken;
  if (f.userName.trim()) o.userName = f.userName.trim();
  return { errors, overrides: o };
}

/** How the Red planner (A-03) ended in each run: outcome -> count, from the operator audit. */
export function plannerOutcomes(records: RunRecord[]) {
  const out = new Map<string, number>();
  let llm = 0;
  let fallback = 0;
  for (const r of records)
    for (const a of r.audit)
      if (a.action === "plan") {
        const res = a.result ?? "unknown";
        out.set(res, (out.get(res) ?? 0) + 1);
        if (a.source === "llm") llm++;
        else fallback++;
      }
  return { byResult: [...out.entries()].sort((a, b) => b[1] - a[1]), llm, fallback, total: llm + fallback };
}

export type ObservedAsset = { asset_id: string; hostname: string | null; tier: number | null; alerts: number; incidents: number; findings: number };

/** Assets referenced by live Blue alerts/incidents and Red findings (standalone view of the registry). */
export function observedAssets(alerts: Alert[], incidents: Incident[], findingAssetIds: string[]): ObservedAsset[] {
  const m = new Map<string, ObservedAsset>();
  const get = (id: string) => m.get(id) ?? (m.set(id, { asset_id: id, hostname: null, tier: null, alerts: 0, incidents: 0, findings: 0 }), m.get(id)!);
  const fill = (a: { asset_id?: string; hostname?: string; criticality_tier?: number } | null | undefined) => {
    if (!a?.asset_id) return null;
    const o = get(a.asset_id);
    o.hostname ??= a.hostname ?? null;
    o.tier ??= a.criticality_tier ?? null;
    return o;
  };
  for (const a of alerts) { const o = fill(a.asset); if (o) o.alerts++; }
  for (const i of incidents) { const o = fill(i.asset); if (o) o.incidents++; }
  for (const id of findingAssetIds) get(id).findings++;
  return [...m.values()].sort((a, b) => (a.tier ?? 9) - (b.tier ?? 9) || (a.hostname ?? a.asset_id).localeCompare(b.hostname ?? b.asset_id));
}
