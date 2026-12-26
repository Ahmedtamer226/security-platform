import { redApi } from "../src/api/red";
import { grcApi } from "../src/api/grc";
import { afterEach, describe, expect, it, vi } from "vitest";
import { ApiError } from "../src/api/http";
import { canAccessGrc, grcAuthApi } from "../src/api/auth";

const BASE = "http://grc.test";
const api = grcAuthApi(BASE);

/** Contract-shaped responses (NOT a real backend and NOT real users); unit-level only. */
const LOGIN_OK = {
  access_token: "sess-token-123",
  token_type: "bearer",
  expires_at: "2099-01-01T00:00:00Z",
  user: { user_id: "u1", username: "ciso.user", display_name: "Chief ISO", role: "ciso", is_active: true },
};
const ERR_401 = { error: { code: "unauthorized", message: "Missing or invalid credentials" } };

const reply = (status: number, body?: unknown) =>
  vi.spyOn(globalThis, "fetch").mockResolvedValue(new Response(body === undefined ? null : JSON.stringify(body), { status }));

afterEach(() => vi.restoreAllMocks());

describe("grc auth client — /auth/login", () => {
  it("parses a schema-valid login response", async () => {
    reply(200, LOGIN_OK);
    await expect(api.login("ciso.user", "pw")).resolves.toMatchObject({ access_token: "sess-token-123", user: { role: "ciso" } });
  });
  it("rejects invalid credentials with a 401 ApiError (GRC error envelope)", async () => {
    reply(401, ERR_401);
    const e = await api.login("x", "y").catch((x: unknown) => x);
    expect(e).toBeInstanceOf(ApiError);
    expect(e).toMatchObject({ status: 401, code: "unauthorized" });
  });
  it("rejects a response that violates the login contract", async () => {
    reply(200, { access_token: "t", token_type: "basic", expires_at: "now", user: {} });
    await expect(api.login("a", "b")).rejects.toMatchObject({ code: "schema" });
  });
  it("posts the credentials as JSON to /api/v1/auth/login", async () => {
    const spy = reply(200, LOGIN_OK);
    await api.login("ciso.user", "secret");
    const [url, init] = spy.mock.calls[0] as [string, RequestInit];
    expect(url).toBe(`${BASE}/api/v1/auth/login`);
    expect(init.method).toBe("POST");
    expect(JSON.parse(String(init.body))).toEqual({ username: "ciso.user", password: "secret" });
  });
});

describe("grc auth client — /auth/me", () => {
  it("parses the principal for a valid token", async () => {
    reply(200, { actor: "user:ciso.user", role: "ciso", kind: "human", user_id: "u1" });
    await expect(api.me("tok")).resolves.toMatchObject({ role: "ciso", kind: "human" });
  });
  it("rejects an expired/invalid token with 401", async () => {
    reply(401, { error: { code: "unauthorized", message: "invalid_or_expired_session" } });
    await expect(api.me("bad")).rejects.toMatchObject({ status: 401 });
  });
  it("sends the bearer header", async () => {
    const spy = reply(200, { actor: "a", role: "ciso", kind: "human", user_id: null });
    await api.me("tok-xyz");
    const [, init] = spy.mock.calls[0] as [string, RequestInit];
    expect((init.headers as Record<string, string>).Authorization).toBe("Bearer tok-xyz");
  });
});

describe("grc auth client — /auth/logout", () => {
  it("returns true on 204", async () => {
    reply(204);
    await expect(api.logout("tok")).resolves.toBe(true);
  });
  it("returns false (never throws) when the server rejects", async () => {
    reply(401, ERR_401);
    await expect(api.logout("tok")).resolves.toBe(false);
  });
});

describe("GRC UI role gate (backend still authorizes)", () => {
  it("permits only ciso and admin", () => {
    expect(canAccessGrc("ciso")).toBe(true);
    expect(canAccessGrc("admin")).toBe(true);
    expect(canAccessGrc("soc_analyst")).toBe(false);
    expect(canAccessGrc("red_operator")).toBe(false);
    expect(canAccessGrc(null)).toBe(false);
    expect(canAccessGrc(undefined)).toBe(false);
  });
});

describe("integrated session propagation", () => {
  it("keeps the operator and service credentials separate on campaign creation", async () => {
    const fetch = reply(403, ERR_401);
    await expect(redApi(BASE, "service", "human").startRun({ noLlm: true })).rejects.toMatchObject({ status: 403 });
    expect(fetch.mock.calls[0]?.[1]?.headers).toMatchObject({
      Authorization: "Bearer human", "X-Service-Token": "service",
    });
  });

  it("uses only human auth for browser asset and exercise requests", async () => {
    const api = grcApi(BASE, "human");
    const fetch = vi.spyOn(globalThis, "fetch").mockImplementation(async () =>
      new Response(JSON.stringify(ERR_401), { status: 401 }));
    for (const call of [api.assets, api.activeExercise, () => api.startExercise("QA run"), () => api.endExercise("id")]) {
      await expect(call()).rejects.toMatchObject({ status: 401 });
      const headers = new Headers(fetch.mock.lastCall?.[1]?.headers);
      expect(headers.get("Authorization")).toBe("Bearer human");
      expect(headers.has("X-Service-Token")).toBe(false);
    }
  });
});
