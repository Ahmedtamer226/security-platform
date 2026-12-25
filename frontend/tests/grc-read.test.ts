import { afterEach, describe, expect, it, vi } from "vitest";
import { ApiError } from "../src/api/http";
import { grcReadApi } from "../src/api/grc-read";

/**
 * Each response below matches the REAL GRC backend builder (risk_to_dict, map_to_dict,
 * framework_status, policy/ai/treatment/approval to_dict, continuity builders, risk_dashboard).
 * Contract-shaped unit mocks — no live backend, no persisted records.
 */
const BASE = "http://grc.test";
const api = grcReadApi(BASE, "tok-1");
const reply = (status: number, body?: unknown) =>
  vi.spyOn(globalThis, "fetch").mockResolvedValue(new Response(body === undefined ? null : JSON.stringify(body), { status }));
afterEach(() => vi.restoreAllMocks());

describe("grc read client — schemas reconciled with backend builders", () => {
  it("risks → {items,total} with nested inherent/residual bands", async () => {
    reply(200, {
      items: [
        { risk_id: "r1", asset_id: "a1b2c3d4", title: "SQLi on login", stride: ["Tampering"], methodology: "iso27005-nist80030", risk_owner: null, inherent: { score: 12, rating: "high" }, residual: { score: 6, rating: "medium" }, status: "open", treatment_status: null },
      ],
      total: 1,
    });
    const r = await api.risks();
    expect(r.total).toBe(1);
    expect(r.items[0]!.inherent.rating).toBe("high");
  });
  it("risks → rejects a response that breaks the contract", async () => {
    reply(200, { items: [{ risk_id: 1 }], total: "x" });
    await expect(api.risks()).rejects.toMatchObject({ code: "schema" });
  });
  it("dashboard → summary + distributions", async () => {
    reply(200, {
      summary: { total_assets: 3, open_findings: 5, critical_findings: 1, total_risks: 4, critical_risks: 1, high_risks: 2, medium_risks: 1, low_risks: 0, inherent_total: 40, residual_total: 18 },
      inherent_distribution: { critical: 1, high: 2, medium: 1, low: 0 },
      residual_distribution: { critical: 0, high: 1, medium: 2, low: 1 },
      stride: { Tampering: 2 },
    });
    const d = await api.dashboard();
    expect(d.summary.total_risks).toBe(4);
    expect(d.residual_distribution.medium).toBe(2);
  });
  it("frameworks → array", async () => {
    reply(200, [{ framework_id: "iso27001", name: "ISO/IEC 27001", publisher: "ISO" }]);
    expect((await api.frameworks())[0]!.name).toContain("ISO");
  });
  it("policies / mappings / treatments / approvals / ai-models / bia / breaches / aars parse", async () => {
    const cases: [() => Promise<unknown>, unknown][] = [
      [() => api.policies(), [{ policy_id: "p1", level: "policy", title: "Access Control", status: "approved", current_version: 2, origin: "ai_draft" }]],
      [() => api.mappings(), [{ mapping_id: "m1", source: { framework_id: "iso27001", clause_id: "A.5.1" }, target: { framework_id: "nist", clause_id: "PR.AC-1" }, classification: "equivalent", review_status: "approved", reviewer: "ciso" }]],
      [() => api.treatments(), [{ treatment_id: "t1", risk_id: "r1", strategy: "mitigate", estimated_cost: 1000, status: "planned", owner: "sec" }]],
      [() => api.approvals(), [{ request_id: "q1", request_type: "risk_acceptance", title: "Accept R1", status: "pending", requested_by: "owner", requested_at: "2026-12-25T00:00:00Z" }]],
      [() => api.aiModels(), [{ model_id: "qwen", approval_status: "approved", reviewed_by: "ciso" }]],
      [() => api.bia(), [{ bia_id: "b1", process_name: "Payments", status: "approved" }]],
      [() => api.breaches(), [{ breach_id: "k1", title: "PII exposure", regulation: "GDPR", status: "pending_notification" }]],
      [() => api.aars(), [{ aar_id: "x1", exercise_run_id: "e1", status: "draft" }]],
    ];
    for (const [call, body] of cases) {
      reply(200, body);
      await expect(call()).resolves.toBeDefined();
      vi.restoreAllMocks();
    }
  });
  it("sends the bearer token on every read", async () => {
    const spy = reply(200, []);
    await api.frameworks();
    const [url, init] = spy.mock.calls[0] as [string, RequestInit];
    expect(url).toBe(`${BASE}/api/v1/regulations/frameworks`);
    expect((init.headers as Record<string, string>).Authorization).toBe("Bearer tok-1");
  });
  it("surfaces 401 and 403 as ApiError (states handle them)", async () => {
    reply(401, { error: { code: "unauthorized", message: "Missing or invalid credentials" } });
    await expect(api.risks()).rejects.toBeInstanceOf(ApiError);
    vi.restoreAllMocks();
    reply(403, { error: { code: "forbidden", message: "not permitted" } });
    await expect(api.risks()).rejects.toMatchObject({ status: 403 });
  });
});
