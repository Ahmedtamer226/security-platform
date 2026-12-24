import { describe, expect, it } from "vitest";
import { evidenceLinks, parseBudget, parseControlIds, remaining, validateBia } from "../src/workspaces/grc/derive";

describe("BIA validator (M12-01)", () => {
  it("accepts RTO + WRT equal to MTD and tracks RPO independently", () => {
    const r = validateBia({ rto: "120", wrt: "120", mtd: "240", rpo: "600" });
    expect(r.ok).toBe(true);
    expect(r.values).toEqual({ rto: 120, wrt: 120, mtd: 240, rpo: 600 });
  });
  it("rejects RTO + WRT > MTD", () => {
    const r = validateBia({ rto: "200", wrt: "60", mtd: "240", rpo: "60" });
    expect(r.ok).toBe(false);
    expect(r.errors.invariant).toBe("RTO + WRT = 260 min exceeds MTD = 240 min");
  });
  it("rejects non-integer, negative and empty input", () => {
    const r = validateBia({ rto: "1.5", wrt: "-1", mtd: "", rpo: "x" });
    expect(Object.keys(r.errors).sort()).toEqual(["mtd", "rpo", "rto", "wrt"]);
  });
});

describe("helpers", () => {
  it("formats a countdown and flags overdue clocks", () => {
    const now = Date.parse("2026-12-21T00:00:00Z");
    expect(remaining("2026-12-24T00:00:00Z", now)).toEqual({ overdue: false, text: "72:00:00" });
    expect(remaining("2026-12-20T23:59:30Z", now)).toEqual({ overdue: true, text: "-00:00:30" });
  });
  it("parses budgets and control lists", () => {
    expect(parseBudget("25,000.50")).toBe(25000.5);
    expect(parseBudget("0")).toBeNull();
    expect(parseBudget("12.345")).toBeNull();
    expect(parseControlIds("A.5.1, A.5.1 A.8.2;PR.AC-1")).toEqual(["A.5.1", "A.8.2", "PR.AC-1"]);
  });
  it("keeps only incidents Blue linked to Red findings", () => {
    const inc = (id: string, f: string[]) => ({ incident_id: id, related_finding_ids: f }) as never;
    expect(evidenceLinks([inc("a", []), inc("b", ["f1"])]).map((l) => l.incident)).toEqual([inc("b", ["f1"])]);
  });
});
