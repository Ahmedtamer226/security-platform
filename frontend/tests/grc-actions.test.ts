import { describe, expect, it } from "vitest";
import { toPayload, type Workflow } from "../src/workspaces/grc/actions";
import * as flows from "../src/workspaces/grc/flows";

const by = (list: Workflow[], label: string) => list.find((f) => f.label === label)!;

describe("GRC workflow payloads", () => {
  it("puts ids in the path, nests impact ratings and drops empty optionals", () => {
    const bia = toPayload(by(flows.CONTINUITY_FLOWS, "Save BIA entry"), {
      process_name: "Billing", mtd_minutes: "240", "impact_ratings.financial": "4", asset_ids: "",
    });
    expect(bia.body).toEqual({ process_name: "Billing", mtd_minutes: 240, impact_ratings: { financial: 4 } });
    const status = toPayload(by(flows.MAPPING_FLOWS, "Set implementation status"), {
      requirement_id: "r 1", implementation_status: "partial", status_note: "why it is partial", evidence_type: "document", evidence_note: "scan",
    });
    expect(status.path).toBe("/compliance/requirements/r%201/status");
    expect(status.body).toEqual({ implementation_status: "partial", status_note: "why it is partial", evidence: [{ type: "document", ref: null, note: "scan" }] });
  });

  it("every flow has a field for each placeholder in its path", () => {
    for (const list of Object.values(flows)) {
      for (const f of list as Workflow[]) {
        for (const m of f.path.matchAll(/\{(\w+)\}/g)) expect(f.fields.map((x) => x.name), f.label).toContain(m[1]);
      }
    }
  });
});
