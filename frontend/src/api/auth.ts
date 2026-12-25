import { z } from "zod";
import { request } from "./http";

/**
 * GRC human authentication client (Increment 1).
 *
 * Talks ONLY to the real, documented GRC auth endpoints:
 *   POST /api/v1/auth/login   {username, password} -> {access_token, token_type:"bearer", expires_at, user}
 *   GET  /api/v1/auth/me      (Authorization: Bearer <token>) -> principal
 *   POST /api/v1/auth/logout  (Authorization: Bearer <token>) -> 204
 *
 * Humans authenticate with a bearer session token obtained from login. The platform's
 * X-Service-Token (a machine-to-machine credential for API-01/EX-01) is NEVER used here and is
 * never surfaced to a browser user. No GRC business endpoint (M08-M12) is called in this module.
 */

/** Backend roles returned by GRC (app/schemas/auth.py HumanRole). */
export const HUMAN_ROLES = ["red_operator", "soc_analyst", "ciso", "admin"] as const;
export type HumanRole = (typeof HUMAN_ROLES)[number];

/** Roles permitted into the GRC Hub workspace in the UI. The backend remains the real gate. */
export const GRC_ROLES: ReadonlySet<string> = new Set<string>(["ciso", "admin"]);
export const canAccessGrc = (role: string | null | undefined): boolean => !!role && GRC_ROLES.has(role);

/** User object returned inside the login response (app/schemas/auth.py UserOut). */
export const AuthUser = z.object({
  user_id: z.string(),
  username: z.string(),
  display_name: z.string(),
  role: z.string(),
  is_active: z.boolean(),
});
export type AuthUser = z.infer<typeof AuthUser>;

/** POST /auth/login response (app/schemas/auth.py LoginResponse). */
export const LoginResponse = z.object({
  access_token: z.string().min(1),
  token_type: z.literal("bearer"),
  expires_at: z.string().min(1),
  user: AuthUser,
});
export type LoginResponse = z.infer<typeof LoginResponse>;

/** GET /auth/me response (app/api/auth.py me()). */
export const Me = z.object({
  actor: z.string(),
  role: z.string(),
  kind: z.string(),
  user_id: z.string().nullable(),
});
export type Me = z.infer<typeof Me>;

const bearer = (token: string) => ({ Authorization: `Bearer ${token}` });

export function grcAuthApi(base: string) {
  const u = (p: string) => `${base}/api/v1${p}`;
  return {
    /** Exchange username + password for a bearer session. Invalid credentials -> ApiError 401. */
    login: (username: string, password: string) =>
      request(u("/auth/login"), LoginResponse, { method: "POST", body: { username, password }, timeoutMs: 8000 }),
    /** Validate a bearer session and read its principal. Expired/invalid token -> ApiError 401. */
    me: (token: string) => request(u("/auth/me"), Me, { headers: bearer(token), timeoutMs: 4000 }),
    /**
     * Revoke the session server-side. Returns 204 (no body). A failure (already-expired token,
     * service down) is swallowed so the caller can always clear local state afterwards.
     */
    logout: (token: string) =>
      request(u("/auth/logout"), z.unknown(), { method: "POST", headers: bearer(token), timeoutMs: 4000 })
        .then(() => true)
        .catch(() => false),
  };
}
export type GrcAuthApi = ReturnType<typeof grcAuthApi>;
