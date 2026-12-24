import { describe, expect, it } from "vitest";
import { METHOD_PORT, notConnected, PortNotConnectedError, isConnected } from "../src/api/ports/adapter";
import { PORTS, type PortId } from "../src/api/ports/registry";
import { ControlMapping } from "../src/api/ports/contracts";

describe("GRC ports", () => {
  it("every port except ai-governance (Admin, 5.5) has a method on GrcPorts", () => {
    const covered = new Set(Object.values(METHOD_PORT));
    const missing = (Object.keys(PORTS) as PortId[]).filter((p) => !covered.has(p) && p !== "grc.ai-governance");
    expect(missing).toEqual([]);
  });
  it("the not-connected binding refuses every call without a network request", async () => {
    await expect(notConnected.risks()).rejects.toBeInstanceOf(PortNotConnectedError);
    await expect(notConnected.optimize(1000)).rejects.toThrow(/grc.optimizer is not connected/);
    expect(isConnected("grc.posture")).toBe(false);
  });
  it("a mapping must carry clause evidence (M09-02: never similarity alone)", () => {
    const base = { mapping_id: "m", source: { framework: "A", control_id: "1" }, targets: [{ framework: "B", control_id: "2" }], relation: "Equivalent", rationale: "r" };
    expect(ControlMapping.safeParse({ ...base, clause_evidence: [] }).success).toBe(false);
    expect(ControlMapping.safeParse({ ...base, clause_evidence: ["A.5.1"] }).success).toBe(true);
  });
});
