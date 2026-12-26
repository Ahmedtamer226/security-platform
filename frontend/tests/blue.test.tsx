import { describe, expect, it, vi } from "vitest";

// jsdom has no canvas: charts render as a labelled placeholder in these tests.
vi.mock("../src/design-system/components/Chart", () => ({
  Chart: ({ ariaLabel }: { ariaLabel?: string }) => <div role="img" aria-label={ariaLabel} />,
  Sparkline: () => null,
}));
import { fireEvent, render, screen } from "@testing-library/react";
import { MemoryRouter } from "react-router";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import incidentsSample from "../../shared/fixtures/blue/incidents_sample.json";
import { Alert, Incident, PocRetest } from "../src/api/blue";
import { ConfigProvider } from "../src/config/ConfigContext";
import { resolveConfig } from "../src/config/config";
import { FeedbackProvider } from "../src/design-system";
import { AlertDrawer } from "../src/workspaces/blue/AlertDrawer";
import { IncidentDrawer } from "../src/workspaces/blue/IncidentDrawer";
import { allowedActions, detectionKind, evidenceEvents, incidentStage, mitreGrid } from "../src/workspaces/blue/derive";

/** Shapes copied from Blue's live /alerts and /incidents responses (trimmed). */
const ALERT = Alert.parse({
  alert_id: "383de112-aafa-45ea-b678-431557afa79d", source: "R-AUTH-001", name: "Password spraying", mitre_ids: ["T1110.003"],
  entity: "172.22.0.71", host_id: "dc01", asset: { asset_id: "6a1f0c52-3b9e-4d21-9f4a-2c8e7d1b0a01", hostname: "dc01", criticality_tier: 1 },
  severity: "critical", confidence: 0.95, priority: 0.95, detection_sources: ["rule:R-AUTH-001", "ml"], status: "open", low_confidence: false,
  first_seen: "2026-12-21T08:10:04Z", last_seen: "2026-12-21T08:11:15Z", trigger_at: "2026-12-21T08:10:31Z", detected_at: "2026-12-21T08:10:33Z",
  ml: { score: 0.8136, novelty: 0.5787, novel: false, low_confidence: false },
  xai: { model: "blue-rf-1.0", score: 0.8136, base_value: 0.4968, shap_engine: "shap.TreeExplainer",
    top_features: [{ feature: "auth_distinct_users", value: 22, shap: 0.2235 }, { feature: "unusual_port_conns", value: 0, shap: -0.0363 }],
    rule_id: "R-AUTH-001", rule_reasons: ["22 distinct accounts failed from 172.22.0.71 within 600s"], summary: "Password spraying." },
  evidence: [{ event_id: "9f8a27c24f785e000110", source: "windows", timestamp_utc: "2026-12-21T08:10:04Z", raw_log: "{\"EventID\": 4625}" }],
  evidence_count: 23, triage_brief: "Password spraying from 172.22.0.71 affecting dc01.", triage_engine: "template",
  correlation: { exercise_run_ids: [], correlated: false },
});

const incident = (over: Record<string, unknown> = {}) =>
  Incident.parse({
    incident_id: "31f7d0b2-1659-4f03-bb55-68d1400f9826", asset: ALERT.asset, status: "pending_approval", action: "isolate_host",
    target: "isolate_host host=ws-hr-07", gate: { decision: "pending_approval", reason: "target is a tier-1 critical asset: human approval required" },
    approved_by: null, revision: 1, alerts: [ALERT], drivers: [], kpis: { mttd_sec: 29, mttc_sec: null, mttr_sec: null },
    related_finding_ids: [], poc_retests: [], history: [{ ts: "2026-12-21T08:59:20Z", actor: "blue-detector", action: "incident_opened", detail: "1 alert(s)" }],
    last_post: { status: 201, queued: false, error: null, revision: 1 }, contract: { resolved_at: null },
    ...over,
  });

describe("blue derivations", () => {
  it("keeps unmapped host evidence in both alerts and incidents", () => {
    const asset = { asset_id: null, hostname: "unmapped" };
    const alert = Alert.parse({ ...ALERT, asset });
    const incident = Incident.parse({ incident_id: "test", status: "open", asset, alerts: [alert] });
    expect(incident.alerts[0]?.asset?.asset_id).toBeNull();
    expect(Alert.safeParse({ ...ALERT, asset: { asset_id: 12 } }).success).toBe(false);
  });

  it("classifies detectors", () => {
    expect(detectionKind(ALERT)).toBe("hybrid");
    expect(detectionKind({ detection_sources: ["ml"] })).toBe("ml");
    expect(detectionKind({ detection_sources: ["rule:R-AD-002"] })).toBe("rule");
  });
  it("offers only the actions service.py accepts", () => {
    expect(allowedActions(incident())).toEqual(["approve", "reject"]);
    expect(allowedActions(incident({ status: "executed" }))).toEqual(["rollback", "resolve"]);
    expect(allowedActions(incident({ status: "executed", related_finding_ids: ["f"] }))).toEqual(["rollback", "retest", "resolve"]);
    expect(allowedActions(incident({ status: "executed", contract: { resolved_at: "2026-12-21T09:00:00Z" } }))).toEqual(["rollback"]);
    expect(allowedActions(incident({ status: "rolled_back" }))).toEqual([]);
    expect(allowedActions(incident({ status: "not_required" }))).toEqual(["resolve"]);
  });
  it("derives the incident stage", () => {
    expect(incidentStage(incident())).toBe("pending");
    expect(incidentStage(incident({ status: "executed", contract: { resolved_at: "2026-12-21T09:00:00Z" } }))).toBe("resolved");
    expect(incidentStage(incident({ status: "failed" }))).toBe("failed");
  });
  it("places techniques under their tactics", () => {
    const g = mitreGrid([ALERT, { ...ALERT, alert_id: "x", mitre_ids: ["T1557.002", "T9999"], severity: "high" }]);
    expect(g.columns.map((c) => c.tactic)).toEqual(["Credential Access", "Collection"]);
    expect(g.columns[0]!.cells.map((c) => c.id).sort()).toEqual(["T1110.003", "T1557.002"]);
    expect(g.unmapped.map((c) => c.id)).toEqual(["T9999"]);
  });
  it("de-duplicates evidence events across alerts", () => {
    const ev = evidenceEvents([ALERT, { ...ALERT, name: "Other" }]);
    expect(ev).toHaveLength(1);
    expect(ev[0]!.alerts).toEqual(["Password spraying", "Other"]);
  });
  it("accepts the shared Incident v1.0 fixture's PoC retests", () => {
    for (const i of incidentsSample as { poc_retests: unknown[] }[]) for (const r of i.poc_retests) expect(PocRetest.safeParse(r).success).toBe(true);
  });
});

function wrap(ui: React.ReactNode) {
  const cfg = resolveConfig({ mode: "standalone", standalone: { red: "http://127.0.0.1:1", blue: "http://127.0.0.1:2", grc: "http://127.0.0.1:3" }, integrated: { red: "http://127.0.0.1:1", blue: "http://127.0.0.1:2", grc: "http://127.0.0.1:3" }, pollSeconds: 15 } as never, {}, false);
  return render(
    <MemoryRouter>
      <ConfigProvider value={cfg}>
        <QueryClientProvider client={new QueryClient()}>
          <FeedbackProvider>{ui}</FeedbackProvider>
        </QueryClientProvider>
      </ConfigProvider>
    </MemoryRouter>,
  );
}

describe("drawers", () => {
  it("alert drawer shows rule reasons, evidence and the brief", () => {
    wrap(<AlertDrawer alert={ALERT} onClose={() => {}} />);
    expect(screen.getByText("22 distinct accounts failed from 172.22.0.71 within 600s")).toBeInTheDocument();
    expect(screen.getByRole("img", { name: "SHAP contribution per feature" })).toBeInTheDocument();
    fireEvent.click(screen.getByRole("tab", { name: /Evidence/ }));
    expect(screen.getByText(/Showing the 1 evidence events/)).toBeInTheDocument();
    fireEvent.click(screen.getByRole("tab", { name: /Triage brief/ }));
    expect(screen.getByText("Password spraying from 172.22.0.71 affecting dc01.")).toBeInTheDocument();
  });
  it("incident drawer offers approve/reject only while pending", () => {
    wrap(<IncidentDrawer incident={incident()} onClose={() => {}} />);
    expect(screen.getByRole("button", { name: /Approve containment/ })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Reject/ })).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /Roll back/ })).toBeNull();
  });
});
