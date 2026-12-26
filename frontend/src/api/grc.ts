import { z } from "zod";
import { request } from "./http";

/**
 * GRC client: ONLY the endpoints the Shared Technical Standards §3-4 document (API-01, API-03R,
 * EX-01, /health). Every other GRC feature (M08-M12) goes through an integration port in
 * ./ports, which stays "not connected" until GRC publishes openapi.yaml. No endpoint is invented.
 */

export const Exercise = z.looseObject({
  exercise_run_id: z.string(),
  name: z.string().optional(),
  status: z.string(),
  started_at: z.string().optional(),
});
export type Exercise = z.infer<typeof Exercise>;

/** Shared Technical Standards §3: the fixed exercise ID standalone services use (GRC is never called). */
export const STANDALONE_EXERCISE = "66f67171-8704-4437-9b92-de4f9b4715af";

export const AssetProfile = z.looseObject({
  asset_id: z.string(),
  hostname: z.string(),
  ip_or_url: z.string(),
  criticality_tier: z.number().int().min(1).max(4),
  mtd_minutes: z.number(),
  rpo_minutes: z.number(),
  applicable_standards: z.array(z.string()),
});
export type AssetProfile = z.infer<typeof AssetProfile>;

export function grcApi(base: string, sessionToken: string | null) {
  const u = (p: string) => `${base}/api/v1${p}`;
  const headers = sessionToken ? { Authorization: `Bearer ${sessionToken}` } : undefined;
  return {
    /** API-01 */
    assets: () => request(u("/assets/profile"), z.union([z.array(AssetProfile), AssetProfile]), { headers, timeoutMs: 2000 }),
    /** EX-01 */
    activeExercise: () => request(u("/exercises/active"), Exercise, { headers, timeoutMs: 2000 }),
    startExercise: (name: string) => request(u("/exercises"), Exercise, { method: "POST", body: { name }, headers }),
    endExercise: (id: string) => request(u(`/exercises/${encodeURIComponent(id)}/end`), Exercise, { method: "POST", headers }),
  };
}
export type GrcApi = ReturnType<typeof grcApi>;
