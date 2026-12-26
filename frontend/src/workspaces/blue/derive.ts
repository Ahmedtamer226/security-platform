import type { Alert, Incident, IncidentAction, Severity } from "../../api/blue";
import { TACTIC_ORDER, technique } from "../../shared/mitre";

/**
 * Pure derivations for the Blue workspace, from fields Blue's API returns. The action rules mirror
 * blue/src/blue_team/service.py so the UI never offers an action the service would refuse.
 */

export type DetectionKind = "hybrid" | "rule" | "ml";
export function detectionKind(a: Pick<Alert, "detection_sources">): DetectionKind {
  const rule = a.detection_sources.some((s) => s.startsWith("rule:"));
  const ml = a.detection_sources.includes("ml");
  return rule && ml ? "hybrid" : rule ? "rule" : "ml";
}

const SEV_RANK: Record<Severity, number> = { critical: 4, high: 3, medium: 2, low: 1 };
export const sevRank = (s: Severity) => SEV_RANK[s];

export type TechniqueCell = { id: string; name: string; tactic: string; alerts: Alert[]; maxSeverity: Severity };

/** Alerts grouped by technique and placed under each of the technique's tactics. */
export function mitreGrid(alerts: Alert[]) {
  const byTech = new Map<string, Alert[]>();
  for (const a of alerts) for (const id of new Set(a.mitre_ids)) byTech.set(id, [...(byTech.get(id) ?? []), a]);
  const columns = new Map<string, TechniqueCell[]>();
  const unmapped: TechniqueCell[] = [];
  for (const [id, list] of byTech) {
    const t = technique(id);
    const maxSeverity = list.reduce<Severity>((m, a) => (SEV_RANK[a.severity] > SEV_RANK[m] ? a.severity : m), "low");
    const tactics = t?.tactics ?? [];
    if (tactics.length === 0) unmapped.push({ id, name: "Not in Blue's ATT&CK reference", tactic: "—", alerts: list, maxSeverity });
    for (const tactic of tactics) columns.set(tactic, [...(columns.get(tactic) ?? []), { id, name: t!.name, tactic, alerts: list, maxSeverity }]);
  }
  const ordered = TACTIC_ORDER.filter((t) => columns.has(t)).map((t) => ({ tactic: t, cells: columns.get(t)!.sort((a, b) => b.alerts.length - a.alerts.length) }));
  return { columns: ordered, unmapped, techniques: byTech.size };
}

export type IncidentStage = "pending" | "contained" | "simulated" | "dismissed" | "failed" | "rolled_back" | "resolved";

export function resolvedAt(i: Incident): string | null {
  const v = i.contract?.resolved_at;
  return typeof v === "string" ? v : null;
}

export function incidentStage(i: Incident): IncidentStage {
  if (resolvedAt(i)) return "resolved";
  switch (i.status) {
    case "pending_approval": return "pending";
    case "executed": return "contained";
    case "simulated": return "simulated";
    case "not_required": return "dismissed";
    case "rolled_back": return "rolled_back";
    default: return "failed";
  }
}

export const STAGE_LABEL: Record<IncidentStage, string> = {
  pending: "Awaiting approval", contained: "Contained", simulated: "Simulated only", dismissed: "Dismissed", failed: "Failed", rolled_back: "Rolled back", resolved: "Resolved",
};

/** Actions service.py accepts in the incident's current state. */
export function allowedActions(i: Incident): IncidentAction[] {
  const out: IncidentAction[] = [];
  if (i.status === "pending_approval") out.push("approve", "reject");
  if (i.status === "executed") out.push("rollback");
  if (i.related_finding_ids.length > 0) out.push("retest");
  if ((i.status === "executed" || i.status === "not_required") && !resolvedAt(i)) out.push("resolve");
  return out;
}

export type ProtectionRow = { incident: Incident; decision: string; reason: string };

/** Every gate decision Blue made: why containment ran automatically or waited for a human. */
export function gateDecisions(incidents: Incident[]): ProtectionRow[] {
  return incidents.filter((i) => i.gate).map((i) => ({ incident: i, decision: i.gate!.decision, reason: i.gate!.reason ?? "" }));
}

/** Evidence events across alerts, newest first, de-duplicated by event id. */
export function evidenceEvents(alerts: Alert[]) {
  const seen = new Map<string, { event_id: string; source: string; timestamp_utc: string; raw_log: string; alerts: string[] }>();
  for (const a of alerts)
    for (const e of a.evidence) {
      const cur = seen.get(e.event_id);
      if (cur) cur.alerts.push(a.name);
      else seen.set(e.event_id, { ...e, alerts: [a.name] });
    }
  return [...seen.values()].sort((x, y) => y.timestamp_utc.localeCompare(x.timestamp_utc));
}

/** Pretty-print a raw log line when it is JSON (Windows events are), else keep it as is. */
export function prettyRaw(raw: string): string {
  try {
    return JSON.stringify(JSON.parse(raw), null, 2);
  } catch {
    return raw;
  }
}
