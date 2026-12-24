import { afterEach, describe, expect, it, vi } from "vitest";
import { z } from "zod";
import { ApiError, request } from "../src/api/http";

const reply = (status: number, body: unknown) =>
  vi.spyOn(globalThis, "fetch").mockResolvedValue(new Response(JSON.stringify(body), { status }));

afterEach(() => vi.restoreAllMocks());

describe("request", () => {
  it("returns schema-checked data", async () => {
    reply(200, { a: 1 });
    await expect(request("http://x", z.object({ a: z.number() }))).resolves.toEqual({ a: 1 });
  });
  it("rejects a response that does not match the schema", async () => {
    reply(200, { a: "1" });
    await expect(request("http://x", z.object({ a: z.number() }))).rejects.toMatchObject({ code: "schema" });
  });
  it("surfaces the Red error envelope", async () => {
    reply(422, { error: { code: "live_required", message: "start the lab" } });
    const e = await request("http://x", z.unknown()).catch((x: unknown) => x);
    expect(e).toBeInstanceOf(ApiError);
    expect(e).toMatchObject({ status: 422, code: "live_required", message: "start the lab" });
  });
  it("reports an unreachable service as a network error", async () => {
    vi.spyOn(globalThis, "fetch").mockRejectedValue(new TypeError("Failed to fetch"));
    await expect(request("http://x", z.unknown())).rejects.toMatchObject({ code: "network", status: null });
  });
});
