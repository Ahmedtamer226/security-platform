import { afterEach, describe, expect, it, vi } from "vitest";
import { redApi } from "../src/api/red";

afterEach(() => vi.unstubAllGlobals());

function stubFetch() {
  const calls: { url: string; headers: Record<string, string> }[] = [];
  vi.stubGlobal("fetch", vi.fn(async (url: string, init: RequestInit) => {
    calls.push({ url, headers: (init.headers ?? {}) as Record<string, string> });
    return new Response("[]", { status: 200, headers: { "Content-Type": "application/json" } });
  }));
  return calls;
}

describe("Red client service token", () => {
  it("sends X-Service-Token when one is configured", async () => {
    const calls = stubFetch();
    await redApi("http://127.0.0.1:8002", "t0k").runs();
    expect(calls[0]?.headers["X-Service-Token"]).toBe("t0k");
  });
  it("sends no token header when none is configured", async () => {
    const calls = stubFetch();
    await redApi("http://127.0.0.1:8912").runs();
    expect("X-Service-Token" in (calls[0]?.headers ?? {})).toBe(false);
  });
});
