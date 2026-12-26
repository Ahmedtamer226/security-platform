import { z } from "zod";
import { request } from "./http";
import { Finding } from "./contracts/finding";

/** Red run-trigger API (red/src/red_team/service/run_api.py). Shapes mirror that module. */

export const RunStatus = z.enum(["queued", "recon", "campaign", "done", "error"]);
export const RunSummary = z.looseObject({
  run_id: z.string(),
  status: RunStatus,
  live: z.boolean(),
  no_llm: z.boolean(),
  started_at: z.string().nullable(),
  finished_at: z.string().nullable(),
  source: z.string().optional(),
});
export type RunSummary = z.infer<typeof RunSummary>;

export const AssetOutcome = z.looseObject({
  asset_id: z.string(),
  plan_source: z.string(),
  verified: z.number(),
  weaknesses: z.number(),
  posted: z.number(),
  queued: z.number(),
  rejected: z.number(),
  errors: z.number(),
});
export type AssetOutcome = z.infer<typeof AssetOutcome>;

export const AuditLine = z.looseObject({
  ts: z.string(),
  action: z.string(),
  result: z.string().nullable().optional(),
  actor: z.string().optional(),
  target: z.string().nullable().optional(),
  exercise_run_id: z.string().nullable().optional(),
  // engine.run / campaign.end / plan carry counters and the planner source
  verified: z.number().optional(),
  rejected: z.number().optional(),
  weaknesses: z.number().optional(),
  posted: z.number().optional(),
  queued: z.number().optional(),
  source: z.string().optional(),
  n: z.number().optional(),
});
export type AuditLine = z.infer<typeof AuditLine>;

export const RunRecord = RunSummary.extend({
  campaign_run: z
    .looseObject({ mode: z.string().optional(), exercise_run_id: z.string().optional(), assets: z.array(AssetOutcome) })
    .nullable()
    .optional(),
  // A run still in progress has `audit: null` until its audit log exists.
  audit: z.array(AuditLine).nullish().transform((v) => v ?? []),
  error: z.string().nullable().optional(),
  log_tail: z.array(z.string()).nullish().transform((v) => v ?? []),
});
export type RunRecord = z.infer<typeof RunRecord>;

/** Finding (shared/contracts/schemas/finding.schema.json); full type generated in 5.2. */
export const FindingLite = z.looseObject({
  finding_id: z.string(),
  title: z.string(),
  cvss_score: z.number(),
  cwe: z.string(),
  mitre_attack_id: z.string(),
  detected_at: z.string().optional(),
  asset_id: z.string().optional(),
  poc: z.looseObject({ vulnerability: z.looseObject({ name: z.string().optional() }).optional() }).optional(),
});
export type FindingLite = z.infer<typeof FindingLite>;
/** `queued` holds export-guarded Finding v1.0 payloads; a payload that fails the contract is an error. */
export const FindingsView = z.object({ queued: z.array(Finding), rejected: z.array(Finding) });
export type FindingsView = z.infer<typeof FindingsView>;

export const ServiceCheck = z.looseObject({
  name: z.string(),
  kind: z.string(),
  endpoint: z.string(),
  up: z.boolean(),
  latency_ms: z.number().optional(),
  models: z.array(z.string()).optional(),
  error: z.string().optional(),
});
export type ServiceCheck = z.infer<typeof ServiceCheck>;

export const Endpoint = z.looseObject({
  id: z.string(),
  url: z.string(),
  method: z.string(),
  source: z.string(),
  content_type: z.string().nullable().optional(),
  auth_required: z.boolean(),
  params: z.array(z.looseObject({ name: z.string(), location: z.string().optional(), type: z.string().optional() })).default([]),
});
export type Endpoint = z.infer<typeof Endpoint>;

export const Asm = z.looseObject({
  asm_version: z.string().optional(),
  exercise_run_id: z.string(),
  target: z.string(),
  in_scope: z.boolean(),
  generated_at: z.string(),
  endpoints: z.array(Endpoint),
  forms: z.array(z.looseObject({ id: z.string(), action: z.string(), method: z.string(), fields: z.array(z.string()).default([]), csrf: z.boolean().optional() })),
  cookies: z.array(z.looseObject({ name: z.string(), http_only: z.boolean().optional(), secure: z.boolean().optional(), same_site: z.string().nullable().optional() })),
  session: z.looseObject({ auth_type: z.string(), login_endpoint: z.string().nullable().optional(), token_location: z.string().nullable().optional() }).nullable(),
  sources_used: z.array(z.string()).default([]),
});
export type Asm = z.infer<typeof Asm>;

export const ReconReport = z.looseObject({
  rank: z.number().optional(),
  target: z.string().optional(),
  status: z.string(),
  error: z.string().nullable().optional(),
  crawl: z.looseObject({ fetched: z.number().optional(), failed: z.number().optional(), offsite: z.number().optional(), refused: z.unknown().optional() }).optional(),
  openapi_fetch: z.looseObject({ candidates: z.number().optional(), documents: z.number().optional() }).nullable().optional(),
  provenance: z.array(z.looseObject({ sources: z.array(z.string()).default([]) })).default([]),
  conflicts: z.array(z.unknown()).default([]),
  excluded: z.array(z.unknown()).default([]),
  diagnostics: z.unknown().optional(),
});
export type ReconReport = z.infer<typeof ReconReport>;

export const ReconView = z.object({
  summary: z
    .looseObject({
      mode: z.string().optional(),
      exercise_run_id: z.string().optional(),
      generated_at: z.string().optional(),
      targets: z.array(z.looseObject({ rank: z.number(), asset_id: z.string(), status: z.string(), error: z.string().nullable().optional(), endpoints: z.number().nullable().optional() })).default([]),
      skipped: z.array(z.looseObject({ asset_id: z.string().optional(), reason: z.string().optional() })).default([]),
    })
    .nullable(),
  assets: z.array(z.looseObject({ asset_id: z.string(), status: z.string().nullable().optional(), asm: Asm.nullable(), report: ReconReport.nullable() })),
});
export type ReconView = z.infer<typeof ReconView>;

export const ScopeView = z.union([
  z.looseObject({
    valid: z.literal(true),
    file: z.string(),
    allowed_hosts: z.array(z.string()),
    allowed_networks: z.array(z.string()),
    allowed_schemes: z.array(z.string()),
    strict_hosts: z.boolean(),
  }),
  z.looseObject({ valid: z.literal(false), error: z.string() }),
]);
export type ScopeView = z.infer<typeof ScopeView>;

/** `serviceToken` is sent as X-Service-Token (Standards §4) when set: Red requires it whenever
 *  ADMIN_SERVICE_TOKEN is configured on the service (always in integrated mode). */
export function redApi(base: string, serviceToken = "", sessionToken: string | null = null) {
  const u = (p: string) => `${base}/api/v1/red${p}`;
  const headers = serviceToken ? { "X-Service-Token": serviceToken } : undefined;
  return {
    runs: () => request(u("/runs"), z.array(RunSummary), { headers }),
    run: (id: string) => request(u(`/runs/${encodeURIComponent(id)}`), RunRecord, { headers }),
    findings: (id: string) => request(u(`/runs/${encodeURIComponent(id)}/findings`), FindingsView, { headers }),
    recon: (id: string) => request(u(`/runs/${encodeURIComponent(id)}/recon`), ReconView, { headers }),
    scope: () => request(u("/scope"), ScopeView, { headers }),
    services: () => request(u("/services"), z.array(ServiceCheck), { timeoutMs: 10000, headers }),
    startRun: (opts: { noLlm: boolean }) =>
      request(u("/runs"), RunSummary, {
        method: "POST",
        body: { live: true, no_llm: opts.noLlm },
        // Integrated mode: Red records which GRC operator started the run.
        headers: sessionToken ? { ...headers, Authorization: `Bearer ${sessionToken}` } : headers,
      }),
  };
}
export type RedApi = ReturnType<typeof redApi>;
