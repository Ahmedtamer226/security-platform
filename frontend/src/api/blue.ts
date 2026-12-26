import { z } from "zod";
import { request } from "./http";

/** Blue FastAPI (blue/src/blue_team/api.py). Owned by the Blue team: read its shapes, never change them. */

export const Severity = z.enum(["critical", "high", "medium", "low"]);
export type Severity = z.infer<typeof Severity>;

// Blue keeps evidence for unmapped hosts and explicitly returns a null registry ID.
const Asset = z.looseObject({ asset_id: z.string().nullish(), hostname: z.string().optional(), criticality_tier: z.number().optional() });

export const TopFeature = z.looseObject({ feature: z.string(), value: z.number(), shap: z.number() });
export type TopFeature = z.infer<typeof TopFeature>;

export const Evidence = z.looseObject({ event_id: z.string(), source: z.string(), timestamp_utc: z.string(), raw_log: z.string() });
export type Evidence = z.infer<typeof Evidence>;

export const Alert = z.looseObject({
  alert_id: z.string(),
  source: z.string().optional(),
  name: z.string(),
  severity: Severity,
  confidence: z.number(),
  priority: z.number().optional(),
  mitre_ids: z.array(z.string()).default([]),
  entity: z.string().nullable().optional(),
  host_id: z.string().nullable().optional(),
  asset: Asset.nullable().optional(),
  detection_sources: z.array(z.string()).default([]),
  status: z.string().optional(),
  low_confidence: z.boolean().optional(),
  first_seen: z.string().nullable().optional(),
  last_seen: z.string().nullable().optional(),
  trigger_at: z.string().nullable().optional(),
  detected_at: z.string().nullable().optional(),
  ml: z.looseObject({ score: z.number().nullable().optional(), novelty: z.number().nullable().optional(), novel: z.boolean().optional(), low_confidence: z.boolean().optional() }).nullable().optional(),
  xai: z
    .looseObject({
      model: z.string().optional(),
      score: z.number().nullable().optional(),
      base_value: z.number().nullable().optional(),
      shap_engine: z.string().optional(),
      top_features: z.array(TopFeature).default([]),
      rule_id: z.string().nullable().optional(),
      rule_reasons: z.array(z.string()).default([]),
      summary: z.string().optional(),
    })
    .nullable()
    .optional(),
  evidence: z.array(Evidence).default([]),
  evidence_count: z.number().optional(),
  triage_brief: z.string().nullable().optional(),
  triage_engine: z.string().nullable().optional(),
  correlation: z.looseObject({ exercise_run_ids: z.array(z.string()).default([]), correlated: z.boolean().optional() }).nullable().optional(),
});
export type Alert = z.infer<typeof Alert>;

export const IncidentStatus = z.enum(["not_required", "pending_approval", "executed", "simulated", "failed", "rolled_back"]);

export const PocRetest = z.looseObject({
  poc_id: z.string(),
  finding_id: z.string(),
  result: z.enum(["vulnerable", "patched", "inconclusive"]),
  control_check: z.enum(["passed", "failed"]),
  retested_at: z.string(),
});
export type PocRetest = z.infer<typeof PocRetest>;

export const Driver = z.looseObject({
  driver: z.string(),
  action: z.string().optional(),
  status: z.string(),
  detail: z.string().nullable().optional(),
  command: z.unknown().optional(),
  rule_id: z.string().nullable().optional(),
});
export type Driver = z.infer<typeof Driver>;

export const HistoryLine = z.looseObject({ ts: z.string(), actor: z.string().optional(), action: z.string(), detail: z.string().nullable().optional() });

export const Incident = z.looseObject({
  incident_id: z.string(),
  status: z.string(),
  asset: Asset.nullable().optional(),
  action: z.string().nullable().optional(),
  target: z.string().nullable().optional(),
  plan_note: z.string().nullable().optional(),
  brief: z.string().nullable().optional(), // M06-04: one brief for the correlated alerts
  brief_engine: z.string().nullable().optional(),
  gate: z.looseObject({ decision: z.string(), reason: z.string().optional() }).nullable().optional(),
  approved_by: z.string().nullable().optional(),
  revision: z.number().optional(),
  alerts: z.array(Alert).default([]),
  drivers: z.array(Driver).default([]),
  kpis: z
    .object({ mttd_sec: z.number().nullable(), mttc_sec: z.number().nullable(), mttr_sec: z.number().nullable() })
    .partial()
    .default({}),
  history: z.array(HistoryLine).default([]),
  related_finding_ids: z.array(z.string()).default([]),
  poc_retests: z.array(PocRetest).default([]),
  last_post: z.looseObject({ status: z.number().nullable().optional(), queued: z.boolean().optional(), error: z.string().nullable().optional(), revision: z.number().optional() }).nullable().optional(),
  /** The Incident v1.0 payload Blue posts to GRC (API-04). */
  contract: z.record(z.string(), z.unknown()).nullable().optional(),
});
export type Incident = z.infer<typeof Incident>;

export const ContainmentRule = z.looseObject({
  rule_id: z.string().optional(),
  action: z.string(),
  value: z.string(),
  incident_id: z.string().optional(),
  created_at: z.string().optional(),
});
export type ContainmentRule = z.infer<typeof ContainmentRule>;
export const Containment = z.looseObject({ revision: z.number(), updated_at: z.string().nullable().optional(), rules: z.array(ContainmentRule).default([]) });
export type Containment = z.infer<typeof Containment>;

export const Matrix = z.looseObject({
  TP: z.number(), TN: z.number(), FP: z.number(), FN: z.number(),
  precision: z.number(), recall: z.number(), f1: z.number(), accuracy: z.number(),
  false_positive_rate: z.number().optional(),
});
export type Matrix = z.infer<typeof Matrix>;
export const Metrics = z.looseObject({
  model: z.string().optional(),
  threshold: z.number().optional(),
  test_windows: z.number().optional(),
  malicious_windows: z.number().optional(),
  benign_windows: z.number().optional(),
  rules: Matrix,
  ml: Matrix,
  hybrid: Matrix,
  threshold_sweep: z.array(z.looseObject({ threshold: z.number(), ml: Matrix, hybrid: Matrix })).default([]),
  per_attack: z.record(z.string(), z.looseObject({ windows: z.number(), recall_rules: z.number(), recall_ml: z.number(), recall_hybrid: z.number() })).default({}),
  per_os_hybrid: z.record(z.string(), Matrix).default({}),
});
export type Metrics = z.infer<typeof Metrics>;

export const IngestReport = z.looseObject({
  parsed: z.record(z.string(), z.number()).default({}),
  skipped: z.record(z.string(), z.number()).default({}),
  errors: z.record(z.string(), z.number()).default({}),
  duplicates: z.number().default(0),
});
export type IngestReport = z.infer<typeof IngestReport>;
export const IngestResult = z.looseObject({ report: IngestReport.nullable(), incidents: z.array(z.string()).default([]) });
export type IngestResult = z.infer<typeof IngestResult>;

export type IncidentAction = "approve" | "reject" | "rollback" | "retest" | "resolve";

/** `sessionToken` is the signed-in GRC session: in integrated mode Blue accepts only that for changes. */
export function blueApi(base: string, analystToken: string, sessionToken: string | null = null) {
  const u = (p: string) => `${base}/api/v1/blue${p}`;
  const auth: Record<string, string> = {};
  if (analystToken) auth["X-Analyst-Token"] = analystToken;
  if (sessionToken) auth.Authorization = `Bearer ${sessionToken}`;
  return {
    alerts: () => request(u("/alerts"), z.array(Alert), { headers: auth }),
    incidents: () => request(u("/incidents"), z.array(Incident), { headers: auth }),
    containment: () => request(u("/containment"), Containment, { headers: auth }),
    // The endpoint returns {} when no evaluation report exists yet.
    metrics: () => request(u("/metrics"), z.union([Metrics, z.object({}).strict().transform(() => null)])),
    ingest: () => request(u("/ingest"), IngestResult, { method: "POST", headers: auth, timeoutMs: 120000 }),
    /** POST /incidents/{id}/{approve|reject|rollback|retest|resolve}; retest takes no body. */
    act: (id: string, action: IncidentAction, body: { analyst_id: string; reason?: string; note?: string }) =>
      request(u(`/incidents/${encodeURIComponent(id)}/${action}`), Incident, {
        method: "POST",
        headers: auth,
        body: action === "retest" ? undefined : body,
        timeoutMs: action === "retest" ? 120000 : 15000,
      }),
  };
}
export type BlueApi = ReturnType<typeof blueApi>;
