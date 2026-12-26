import { describe, expect, it } from "vitest";
import { ALL_PAGES, WORKSPACES, workspaceOf, mayOpenWorkspace } from "../src/app/nav";
import { PORTS } from "../src/api/ports/registry";

/** Every mandatory feature of SRS v2.0 Part A (M01-01 … M12-04). */
const MANDATORY: Record<string, number> = { M01: 6, M02: 5, M03: 4, M04: 4, M05: 4, M06: 5, M07: 4, M08: 4, M09: 4, M10: 4, M11: 3, M12: 4 };
const ALL_IDS = Object.entries(MANDATORY).flatMap(([m, n]) => Array.from({ length: n }, (_, i) => `${m}-0${i + 1}`));

describe("navigation model", () => {
  it("lists all 51 mandatory feature IDs", () => {
    expect(ALL_IDS).toHaveLength(51);
  });

  it("gives every mandatory SRS feature at least one page", () => {
    const covered = new Set(ALL_PAGES.flatMap((p) => p.srs));
    expect(ALL_IDS.filter((id) => !covered.has(id))).toEqual([]);
  });

  it("references only registered GRC ports, and uses every port", () => {
    const used = new Set(ALL_PAGES.flatMap((p) => p.ports ?? []));
    for (const p of used) expect(PORTS).toHaveProperty(p);
    expect(Object.keys(PORTS).filter((p) => !used.has(p as never))).toEqual([]);
  });

  it("has unique paths under each workspace prefix", () => {
    const paths = ALL_PAGES.map((p) => p.path);
    expect(new Set(paths).size).toBe(paths.length);
    for (const w of WORKSPACES) for (const p of w.pages) expect(workspaceOf(p.path)).toBe(w.id);
  });
});

describe("role workspaces (M01-06)", () => {
  it("lets each signed-in role open only its own workspaces", () => {
    const open = (role: string | null) => (["red", "blue", "grc", "admin"] as const).filter((w) => mayOpenWorkspace(role, w));
    expect(open("red_operator")).toEqual(["red"]);
    expect(open("soc_analyst")).toEqual(["blue"]);
    expect(open("ciso")).toEqual(["blue", "grc"]);
    expect(open("admin")).toEqual(["red", "blue", "grc", "admin"]);
    expect(open(null)).toEqual([]);
  });
});

