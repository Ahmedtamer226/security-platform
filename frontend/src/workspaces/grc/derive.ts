import type { Incident } from "../../api/blue";

/** Pure GRC-side helpers. They validate input and arrange live evidence; they never compute risk. */

export type BiaInput = { rto: string; wrt: string; mtd: string; rpo: string };
export type BiaErrors = Partial<Record<keyof BiaInput | "invariant", string>>;

const minutes = (v: string): number | null => (/^\d+$/.test(v.trim()) ? Number(v.trim()) : null);

/**
 * M12-01: RTO + WRT <= MTD is a hard invariant; RPO is tracked independently (backward data loss).
 * Mirrors the rule GRC enforces, so an invalid entry is caught before it is sent.
 */
export function validateBia(i: BiaInput): { ok: boolean; errors: BiaErrors; values: { rto: number; wrt: number; mtd: number; rpo: number } | null } {
  const errors: BiaErrors = {};
  const v = { rto: minutes(i.rto), wrt: minutes(i.wrt), mtd: minutes(i.mtd), rpo: minutes(i.rpo) };
  for (const k of ["rto", "wrt", "mtd", "rpo"] as const) if (v[k] === null) errors[k] = "Whole minutes, 0 or more";
  if (v.mtd === 0) errors.mtd = "MTD must be greater than 0";
  if (v.rto !== null && v.wrt !== null && v.mtd !== null && v.rto + v.wrt > v.mtd)
    errors.invariant = `RTO + WRT = ${v.rto + v.wrt} min exceeds MTD = ${v.mtd} min`;
  const ok = Object.keys(errors).length === 0;
  return { ok, errors, values: ok ? (v as { rto: number; wrt: number; mtd: number; rpo: number }) : null };
}

/** Time left on a statutory clock; negative when overdue. */
export function remaining(deadlineIso: string, now: number) {
  const ms = Date.parse(deadlineIso) - now;
  const sign = ms < 0 ? "-" : "";
  const t = Math.abs(ms);
  const h = Math.floor(t / 3_600_000);
  const m = Math.floor((t % 3_600_000) / 60_000);
  const sec = Math.floor((t % 60_000) / 1000);
  return { overdue: ms < 0, text: `${sign}${String(h).padStart(2, "0")}:${String(m).padStart(2, "0")}:${String(sec).padStart(2, "0")}` };
}

export type EvidenceLink = { incident: Incident; finding_ids: string[] };

/** Blue incidents Blue itself linked to Red findings: the live "evidence" stage of the trace graph. */
export function evidenceLinks(incidents: Incident[]): EvidenceLink[] {
  return incidents.filter((i) => i.related_finding_ids.length > 0).map((i) => ({ incident: i, finding_ids: i.related_finding_ids }));
}

/** Budget input for the optimizer: a positive amount with at most two decimals. */
export function parseBudget(v: string): number | null {
  const t = v.replace(/[, ]/g, "");
  return /^\d+(\.\d{1,2})?$/.test(t) && Number(t) > 0 ? Number(t) : null;
}

/** Control-ID list typed by the user: comma/space separated, de-duplicated. */
export function parseControlIds(v: string): string[] {
  return [...new Set(v.split(/[\s,;]+/).map((x) => x.trim()).filter(Boolean))];
}
