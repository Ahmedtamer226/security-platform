import { describe, expect, it } from "vitest";
import { Finding, PocReplay } from "../src/api/contracts/finding";
import { Asm } from "../src/api/red";

/** The UI's runtime schemas must accept the repository's own contract fixtures (shared/fixtures/red). */
import findingSample from "../../shared/fixtures/red/findings_sample.json";
import pocXss from "../../shared/fixtures/red/poc_reflected_xss.json";
import pocIdor from "../../shared/fixtures/red/poc_chain_idor.json";
import asmSample from "../../shared/fixtures/red/asm_sample.json";

const FIXTURES: Record<string, unknown> = {
  "findings_sample.json": findingSample,
  "poc_reflected_xss.json": pocXss,
  "poc_chain_idor.json": pocIdor,
  "asm_sample.json": asmSample,
};
const fixture = (name: string) => structuredClone(FIXTURES[name]) as Record<string, unknown>;

describe("contract fixtures", () => {
  it("accepts the Finding v1.0 sample", () => {
    const r = Finding.safeParse(fixture("findings_sample.json"));
    expect(r.error?.issues ?? []).toEqual([]);
  });
  it.each(["poc_reflected_xss.json", "poc_chain_idor.json"])("accepts PoC Replay v1.0 %s", (name) => {
    const r = PocReplay.safeParse(fixture(name));
    expect(r.error?.issues ?? []).toEqual([]);
  });
  it("accepts the Attack Surface Map sample", () => {
    const r = Asm.safeParse(fixture("asm_sample.json"));
    expect(r.error?.issues ?? []).toEqual([]);
  });
  it("rejects an unverified finding (verified must be true, ADR-004)", () => {
    expect(Finding.safeParse({ ...fixture("findings_sample.json"), verified: false }).success).toBe(false);
  });
});
