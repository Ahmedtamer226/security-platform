import { afterEach, describe, expect, it, vi } from "vitest";
import { blueApi } from "../src/api/blue";

const sent = () => {
  const fetchMock = vi.fn().mockResolvedValue(new Response("{}", { status: 500 }));
  vi.stubGlobal("fetch", fetchMock);
  return () => new Headers((fetchMock.mock.calls[0]![1] as RequestInit).headers);
};

describe("Blue containment calls (M07-02)", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("sends the signed-in GRC session", async () => {
    const headers = sent();
    await blueApi("http://blue", "", "sess-1").act("i1", "approve", { analyst_id: "a-01" }).catch(() => {});
    expect(headers().get("Authorization")).toBe("Bearer sess-1");
  });

  it("sends no identity when nobody signed in and no token is set", async () => {
    const headers = sent();
    await blueApi("http://blue", "").act("i1", "approve", { analyst_id: "a-01" }).catch(() => {});
    expect(headers().get("Authorization")).toBeNull();
    expect(headers().get("X-Analyst-Token")).toBeNull();
  });
});
