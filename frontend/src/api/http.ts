import type { ZodType } from "zod";

export class ApiError extends Error {
  constructor(
    message: string,
    readonly status: number | null,
    readonly code?: string,
  ) {
    super(message);
    this.name = "ApiError";
  }
}

type Opts = {
  method?: "GET" | "POST" | "PUT" | "PATCH";
  body?: unknown;
  headers?: Record<string, string>;
  timeoutMs?: number;
};

/** Error envelopes used by the services: Red `{error:{code,message}}`, FastAPI `{detail:…}`. */
function errorMessage(body: unknown): { message?: string; code?: string } {
  if (!body || typeof body !== "object") return {};
  const b = body as Record<string, any>;
  const e = b.error ?? b.detail?.error ?? b.detail;
  if (typeof e === "string") return { message: e };
  if (e && typeof e === "object") return { message: e.message ?? e.code, code: e.code };
  return {};
}

/**
 * fetch + timeout + JSON + schema check. A response that does not match `schema` is an error,
 * never silently shown: the UI must not present data it cannot vouch for.
 */
export async function request<T>(url: string, schema: ZodType<T>, opts: Opts = {}): Promise<T> {
  let res: Response;
  try {
    // A FormData body (file upload) sets its own multipart Content-Type.
    const form = typeof FormData !== "undefined" && opts.body instanceof FormData;
    res = await fetch(url, {
      method: opts.method ?? "GET",
      headers: { ...(opts.body !== undefined && !form ? { "Content-Type": "application/json" } : {}), ...opts.headers },
      body: form ? (opts.body as FormData) : opts.body !== undefined ? JSON.stringify(opts.body) : undefined,
      signal: AbortSignal.timeout(opts.timeoutMs ?? 8000),
    });
  } catch (e) {
    const timeout = e instanceof DOMException && e.name === "TimeoutError";
    throw new ApiError(timeout ? `timed out: ${url}` : `unreachable: ${url}`, null, timeout ? "timeout" : "network");
  }
  let body: unknown = null;
  const text = await res.text();
  if (text) {
    try {
      body = JSON.parse(text);
    } catch {
      throw new ApiError(`not JSON: ${url}`, res.status, "bad_json");
    }
  }
  if (!res.ok) {
    const { message, code } = errorMessage(body);
    throw new ApiError(message ?? `HTTP ${res.status}`, res.status, code);
  }
  const parsed = schema.safeParse(body);
  if (!parsed.success) {
    const first = parsed.error.issues[0];
    throw new ApiError(`unexpected response shape from ${url}: ${first?.path.join(".")} ${first?.message}`, res.status, "schema");
  }
  return parsed.data;
}

/** GET /health with a short timeout; true/false only. */
export async function healthy(base: string): Promise<boolean> {
  try {
    const r = await fetch(`${base}/health`, { signal: AbortSignal.timeout(2500) });
    return r.ok;
  } catch {
    return false;
  }
}
