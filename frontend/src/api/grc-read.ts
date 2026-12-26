import { z } from "zod";
import { request } from "./http";

/**
 * GRC READ-ONLY client (Increment 2).
 *
 * Every schema here was reconciled against the REAL GRC backend response (route handlers and their
 * service `*_to_dict` builders in `grc/app/...`), verified against the live `/openapi.json`, NOT
 * guessed from a port name. Objects are loose so an additive backend field never breaks a page;
 * only the fields the UI actually renders are required. These replace the pre-backend guesses in
 * `ports/contracts.ts` for the bound ports.
 *
 * All calls carry the Increment-1 Bearer token and keep http.ts Zod validation. This module issues
 * GET requests only — no business mutation, upload, generation, decision or optimizer call.
 */

const Ts = z.string();
const num = z.number();

// ---- M10 risk register / methodologies / posture ------------------------------------------------
const Band = z.looseObject({ score: num.nullable().optional(), rating: z.string().nullable().optional() });
export const RiskRow = z.looseObject({
  risk_id: z.string(),
  asset_id: z.string(),
  title: z.string(),
  vulnerability: z.string().nullable().optional(),
  stride: z.array(z.string()).default([]),
  methodology: z.string(),
  risk_owner: z.string().nullable().optional(),
  inherent: Band,
  residual: Band,
  status: z.string(),
  treatment_status: z.string().nullable().optional(),
});
export type RiskRow = z.infer<typeof RiskRow>;
export const RiskList = z.looseObject({ items: z.array(RiskRow), total: z.number().int() });

export const Methodology = z.looseObject({ id: z.string(), name: z.string(), description: z.string().nullable().optional(), active: z.boolean() });
export const Methodologies = z.looseObject({ active: z.string(), items: z.array(Methodology), note: z.string().optional() });

export const RiskDashboard = z.looseObject({
  summary: z.looseObject({
    total_assets: num,
    open_findings: num,
    critical_findings: num,
    total_risks: num,
    critical_risks: num,
    high_risks: num,
    medium_risks: num,
    low_risks: num,
    inherent_total: num,
    residual_total: num,
  }),
  // M10-04 before/after: per asset (inherent vs residual) and per containment event.
  risk_by_asset: z.array(z.looseObject({ asset_id: z.string(), hostname: z.string().nullable(), inherent_total: num, residual_total: num })).default([]),
  recent_containments: z.array(z.looseObject({ incident_id: z.string(), risk_id: z.string(), hostname: z.string().nullable(), residual_before: num.nullable(), residual_after: num, at: z.string() })).default([]),
  inherent_distribution: z.record(z.string(), num),
  residual_distribution: z.record(z.string(), num),
  stride: z.record(z.string(), num),
});
export type RiskDashboard = z.infer<typeof RiskDashboard>;

// ---- M08 regulatory frameworks / policies -------------------------------------------------------
export const FrameworkRow = z.looseObject({
  framework_id: z.string(),
  name: z.string(),
  publisher: z.string().nullable().optional(),
});
export type FrameworkRow = z.infer<typeof FrameworkRow>;

export const PolicyRow = z.looseObject({
  policy_id: z.string(),
  level: z.string(),
  parent_id: z.string().nullable().optional(),
  title: z.string(),
  owner: z.string().nullable().optional(),
  status: z.string(),
  current_version: z.union([z.number(), z.string()]).nullable().optional(),
  origin: z.string().nullable().optional(),
});
export type PolicyRow = z.infer<typeof PolicyRow>;

// ---- M09 compliance mappings --------------------------------------------------------------------
const MapSide = z.looseObject({ framework_id: z.string(), clause_id: z.string().nullable().optional() });
export const MappingRow = z.looseObject({
  mapping_id: z.string(),
  source: MapSide,
  target: MapSide,
  classification: z.string(),
  rationale: z.string().nullable().optional(),
  similarity_score: num.nullable().optional(),
  review_status: z.string(),
  reviewer: z.string().nullable().optional(),
});
export type MappingRow = z.infer<typeof MappingRow>;

// ---- M11 treatment / approvals ------------------------------------------------------------------
export const TreatmentRow = z.looseObject({
  treatment_id: z.string(),
  risk_id: z.string(),
  strategy: z.string(),
  description: z.string().nullable().optional(),
  estimated_cost: num.nullable().optional(),
  owner: z.string().nullable().optional(),
  status: z.string(),
  mandatory: z.boolean().nullable().optional(),
});
export type TreatmentRow = z.infer<typeof TreatmentRow>;

export const ApprovalRow = z.looseObject({
  request_id: z.string(),
  request_type: z.string(),
  subject_type: z.string().nullable().optional(),
  title: z.string(),
  status: z.string(),
  requested_by: z.string(),
  requested_at: Ts,
  decided_by: z.string().nullable().optional(),
});
export type ApprovalRow = z.infer<typeof ApprovalRow>;

// ---- M08-04 AI model governance registry --------------------------------------------------------
export const AiModelRow = z.looseObject({
  model_id: z.string(),
  name: z.string().nullable().optional(),
  team: z.string().nullable().optional(),
  provider: z.string().nullable().optional(),
  approval_status: z.string(),
  reviewed_by: z.string().nullable().optional(),
});
export type AiModelRow = z.infer<typeof AiModelRow>;

// ---- M12 continuity / breach / AAR --------------------------------------------------------------
export const BiaRow = z.looseObject({
  bia_id: z.string(),
  process_name: z.string(),
  status: z.string(),
});
export type BiaRow = z.infer<typeof BiaRow>;

export const BreachRow = z.looseObject({
  breach_id: z.string(),
  title: z.string(),
  regulation: z.string().nullable().optional(),
  status: z.string(),
  deadline_at: Ts.nullable().optional(),
});
export type BreachRow = z.infer<typeof BreachRow>;

export const AarRow = z.looseObject({
  aar_id: z.string(),
  exercise_run_id: z.string(),
  status: z.string(),
});
export type AarRow = z.infer<typeof AarRow>;

export function grcReadApi(base: string, token: string) {
  const u = (p: string) => `${base}/api/v1${p}`;
  const headers = { Authorization: `Bearer ${token}` };
  const get = <T>(path: string, schema: z.ZodType<T>) => request(u(path), schema, { headers, timeoutMs: 8000 });
  return {
    // Executive posture (M10-03/04)
    dashboard: () => get("/dashboard/risk", RiskDashboard),
    // Risk register + methodologies (M10-01)
    risks: () => get("/risks?limit=500", RiskList),
    methodologies: () => get("/risk-methodologies", Methodologies),
    // Regulatory frameworks (M08-01)
    frameworks: () => get("/regulations/frameworks", z.array(FrameworkRow)),
    // Policy hierarchy listing (M08-03)
    policies: () => get("/policies", z.array(PolicyRow)),
    // Compliance mappings (M09-01/02)
    mappings: () => get("/compliance/mappings", z.array(MappingRow)),
    // Treatment listing (M11-01)
    treatments: () => get("/treatments", z.array(TreatmentRow)),
    // Approvals queue (M11-03)
    approvals: () => get("/approvals", z.array(ApprovalRow)),
    // AI model governance registry (M08-04)
    aiModels: () => get("/ai-models", z.array(AiModelRow)),
    // Continuity reads (M12)
    bia: () => get("/bia", z.array(BiaRow)),
    breaches: () => get("/breaches", z.array(BreachRow)),
    aars: () => get("/aar", z.array(AarRow)),
  };
}
export type GrcReadApi = ReturnType<typeof grcReadApi>;
