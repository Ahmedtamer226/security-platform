import { z } from "zod";

/**
 * Finding v1.0 + PoC Replay v1.0, mirroring shared/contracts/schemas/{finding,poc_replay}.schema.json
 * (ADR-003/004). Enums and required fields follow the schema; objects are loose so an additive
 * contract change never breaks the UI. tests/contracts.test.ts validates the shared fixtures.
 */

const Uuid = z.string();
const Ts = z.string();
const StepId = z.string();

export const HttpMethod = z.enum(["GET", "POST", "PUT", "PATCH", "DELETE"]);
export const VulnCategory = z.enum(["web", "business_logic", "llm", "api_mobile"]);
export type VulnCategory = z.infer<typeof VulnCategory>;
export const EvidenceType = z.enum(["dom_execution", "timing_diff", "oob_callback", "cross_account", "state_change", "prompt_leak"]);
export const Verifier = z.enum(["playwright", "response_diff", "oob_listener", "two_account", "state_check", "output_inspection"]);

export const Evidence = z.looseObject({ type: EvidenceType, detail: z.string(), artifact_ref: z.string().nullable() });

export const PocStep = z.looseObject({
  step_id: StepId,
  depends_on: z.array(StepId),
  method: HttpMethod,
  url: z.string(),
  headers: z.record(z.string(), z.string()),
  body: z.union([z.record(z.string(), z.unknown()), z.string(), z.null()]),
  timeout_ms: z.number(),
  expected: z.looseObject({ status: z.number(), json_path: z.string().nullable(), body_contains: z.string().nullable() }),
  extract: z.record(z.string(), z.unknown()),
});
export type PocStep = z.infer<typeof PocStep>;

export const Assertion = z.looseObject({
  step_id: StepId,
  subject: z.enum(["status", "body_contains", "json_path_value", "evidence_observed", "elapsed_ms"]),
  op: z.enum(["eq", "ne", "gt", "lt", "contains", "not_contains"]),
  value: z.union([z.string(), z.number(), z.boolean()]),
  json_path: z.string().nullable(),
});
export type Assertion = z.infer<typeof Assertion>;

export const PocReplay = z.looseObject({
  schema_version: z.literal("1.0"),
  poc_id: Uuid,
  finding_id: Uuid,
  asset_id: Uuid,
  exercise_run_id: Uuid,
  vulnerability: z.looseObject({
    category: VulnCategory,
    name: z.string(),
    cwe: z.string(),
    mitre_attack_id: z.string(),
    cvss_vector: z.string(),
    cvss_score: z.number(),
  }),
  auth: z.looseObject({ required: z.boolean(), login_step: StepId.nullable(), session_type: z.enum(["jwt", "cookie", "basic", "none"]) }),
  steps: z.array(PocStep),
  evidence: Evidence,
  assertions: z.looseObject({ success: z.array(Assertion), failure: z.array(Assertion) }),
  control_check: z.looseObject({
    benign_request: z.record(z.string(), z.unknown()),
    expected: z.looseObject({ status: z.number(), body_contains: z.string().nullable() }),
    auth_validated: z.boolean(),
    target_reachable: z.boolean(),
    timeout_ms: z.number(),
    result: z.enum(["passed", "failed"]),
  }),
  replay: z.looseObject({
    status: z.enum(["verified", "unverified"]),
    result: z.enum(["vulnerable", "patched", "inconclusive"]),
    control_check: z.enum(["passed", "failed"]),
    verified_at: Ts,
    verifier: Verifier,
  }),
  created_at: Ts,
});
export type PocReplay = z.infer<typeof PocReplay>;

export const ChainStep = z.looseObject({
  order: z.number().int(),
  poc_step_id: StepId,
  mitre_attack_id: z.string().nullable(),
  description: z.string(),
});
export type ChainStep = z.infer<typeof ChainStep>;

export const Sarif = z.looseObject({ version: z.literal("2.1.0"), runs: z.array(z.unknown()) });

export const Finding = z.looseObject({
  schema_version: z.literal("1.0"),
  finding_id: Uuid,
  exercise_run_id: Uuid,
  asset_id: Uuid,
  title: z.string(),
  cwe: z.string(),
  stride: z.array(z.string()),
  mitre_attack_id: z.string(),
  cvss_vector: z.string(),
  cvss_score: z.number(),
  verified: z.literal(true),
  evidence: Evidence,
  poc: PocReplay,
  chain_steps: z.array(ChainStep),
  detected_at: Ts,
  sarif: Sarif,
});
export type Finding = z.infer<typeof Finding>;
