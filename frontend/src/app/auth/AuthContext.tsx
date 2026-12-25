import { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { ApiError } from "../../api/http";
import { grcAuthApi, canAccessGrc as roleCanAccessGrc, type AuthUser } from "../../api/auth";
import { useConfig } from "../../config/ConfigContext";

/**
 * GRC human-session state for the whole app (Increment 1).
 *
 * Security choices:
 * - The bearer token lives ONLY in memory (React state). It is never written to localStorage or
 *   sessionStorage, so an XSS payload cannot read a persisted session; a page reload signs the
 *   user out and they log in again. (A future httpOnly-cookie flow would need backend support and
 *   is out of this increment's scope.)
 * - The platform service token is never used for human identity and is never shown in this flow.
 * - UI role checks only decide what to render; every GRC request is still authorized by the
 *   backend, which returns 401/403 that this layer surfaces.
 */

export type AuthStatus = "anon" | "authenticating" | "authed";

export type Session = { token: string; expiresAt: string; user: AuthUser };

export type AuthValue = {
  status: AuthStatus;
  user: AuthUser | null;
  role: string | null;
  /** The in-memory bearer token, for authorized GRC calls in later increments. */
  token: string | null;
  error: string | null;
  canAccessGrc: boolean;
  login: (username: string, password: string) => Promise<boolean>;
  logout: () => Promise<void>;
  /** Called by data hooks when a GRC request fails; a 401 clears the session. */
  onAuthError: (status: number | null) => void;
  clearError: () => void;
};

const DEFAULT: AuthValue = {
  status: "anon",
  user: null,
  role: null,
  token: null,
  error: null,
  canAccessGrc: false,
  login: async () => false,
  logout: async () => {},
  onAuthError: () => {},
  clearError: () => {},
};

const Ctx = createContext<AuthValue>(DEFAULT);

export function useAuth(): AuthValue {
  return useContext(Ctx);
}

const loginError = (e: unknown): string => {
  if (e instanceof ApiError) {
    if (e.status === 401) return "Invalid username or password.";
    if (e.status === 429) return "Too many attempts. Please wait and try again.";
    if (e.status === null) return `GRC service is not reachable (${e.message}).`;
    return e.message || `Sign-in failed (HTTP ${e.status}).`;
  }
  return e instanceof Error ? e.message : "Sign-in failed.";
};

export function AuthProvider({ children }: { children: ReactNode }) {
  const config = useConfig();
  const api = useMemo(() => grcAuthApi(config.urls.grc), [config.urls.grc]);

  const [session, setSession] = useState<Session | null>(null);
  const [status, setStatus] = useState<AuthStatus>("anon");
  const [error, setError] = useState<string | null>(null);
  const expiryTimer = useRef<ReturnType<typeof setTimeout> | null>(null);

  const clearTimer = () => {
    if (expiryTimer.current) {
      clearTimeout(expiryTimer.current);
      expiryTimer.current = null;
    }
  };

  const clearSession = useCallback((message: string | null) => {
    clearTimer();
    setSession(null);
    setStatus("anon");
    if (message !== undefined) setError(message);
  }, []);

  // Auto-clear when the server-declared expiry passes while the tab stays open.
  useEffect(() => {
    clearTimer();
    if (!session) return;
    const ms = Date.parse(session.expiresAt) - Date.now();
    if (Number.isNaN(ms)) return;
    if (ms <= 0) {
      clearSession("Your session has expired. Please sign in again.");
      return;
    }
    expiryTimer.current = setTimeout(
      () => clearSession("Your session has expired. Please sign in again."),
      Math.min(ms, 2_147_483_647),
    );
    return clearTimer;
  }, [session, clearSession]);

  const login = useCallback(
    async (username: string, password: string): Promise<boolean> => {
      setStatus("authenticating");
      setError(null);
      try {
        const res = await api.login(username, password);
        setSession({ token: res.access_token, expiresAt: res.expires_at, user: res.user });
        setStatus("authed");
        return true;
      } catch (e) {
        clearSession(loginError(e));
        return false;
      }
    },
    [api, clearSession],
  );

  const logout = useCallback(async () => {
    const token = session?.token;
    clearSession(null);
    if (token) await api.logout(token); // best-effort server-side revoke; local state already cleared
  }, [api, session, clearSession]);

  const onAuthError = useCallback(
    (httpStatus: number | null) => {
      if (httpStatus === 401) clearSession("Your session has expired. Please sign in again.");
    },
    [clearSession],
  );

  const value: AuthValue = useMemo(
    () => ({
      status,
      user: session?.user ?? null,
      role: session?.user.role ?? null,
      token: session?.token ?? null,
      error,
      canAccessGrc: roleCanAccessGrc(session?.user.role),
      login,
      logout,
      onAuthError,
      clearError: () => setError(null),
    }),
    [status, session, error, login, logout, onAuthError],
  );

  return <Ctx.Provider value={value}>{children}</Ctx.Provider>;
}
