import { describe, expect, it } from "vitest";
import kb from "../../blue/src/blue_team/triage/mitre_kb.json";
import { TACTIC_ORDER, TECHNIQUES, technique } from "../src/shared/mitre";

describe("MITRE reference", () => {
  it("matches Blue's triage knowledge base", () => {
    const fromKb = Object.fromEntries((kb as { id: string; name: string; tactic: string }[]).map((t) => [t.id, { id: t.id, name: t.name, tactics: t.tactic.split(",").map((x) => x.trim()) }]));
    expect(TECHNIQUES).toEqual(fromKb);
  });
  it("orders every tactic it uses", () => {
    for (const t of Object.values(TECHNIQUES)) for (const tac of t.tactics) expect(TACTIC_ORDER).toContain(tac);
  });
  it("falls back from a sub-technique to its parent", () => {
    expect(technique("T1110.999")?.id).toBe("T1110");
    expect(technique("T9999")).toBeNull();
  });
});
