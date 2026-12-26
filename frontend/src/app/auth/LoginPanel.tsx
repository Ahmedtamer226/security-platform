import { useState, type FormEvent } from "react";
import { LogIn, ShieldCheck } from "lucide-react";
import { Button, Card, PageHeader } from "../../design-system";
import { useAuth } from "./AuthContext";

const inputStyle: React.CSSProperties = {
  width: "100%",
  boxSizing: "border-box",
  padding: "9px 11px",
  borderRadius: 8,
  border: "1px solid var(--line, #2a3348)",
  background: "var(--surface-2, #141a2a)",
  color: "var(--ink, #eef2fb)",
  font: "inherit",
};

/**
 * GRC sign-in. Posts username + password to the real GRC /auth/login via the auth context.
 * No credentials are stored or echoed; the bearer token the context keeps lives only in memory.
 */
export function LoginPanel({ embedded = false }: { embedded?: boolean }) {
  const auth = useAuth();
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const busy = auth.status === "authenticating";

  const onSubmit = (e: FormEvent) => {
    e.preventDefault();
    if (!username || !password || busy) return;
    void auth.login(username.trim(), password);
  };

  return (
    <>
      {!embedded && <PageHeader title="Sign in to the GRC Hub" subtitle="Governance, Risk & Compliance requires a human session." />}
      <Card title="GRC sign-in" icon={<ShieldCheck />} subtitle="bearer session · GRC /auth/login">
        <form onSubmit={onSubmit} style={{ display: "grid", gap: 14, maxWidth: 360 }} aria-label="GRC sign-in">
          <label style={{ display: "grid", gap: 6 }}>
            <span className="dim" style={{ fontSize: 13 }}>Username</span>
            <input
              style={inputStyle}
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              autoComplete="username"
              name="username"
              disabled={busy}
              required
            />
          </label>
          <label style={{ display: "grid", gap: 6 }}>
            <span className="dim" style={{ fontSize: 13 }}>Password</span>
            <input
              style={inputStyle}
              type="password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              autoComplete="current-password"
              name="password"
              disabled={busy}
              required
            />
          </label>
          {auth.error && (
            <div role="alert" style={{ color: "var(--bad, #ff6b6b)", fontSize: 13 }}>
              {auth.error}
            </div>
          )}
          <div>
            <Button variant="primary" icon={<LogIn />} disabled={busy || !username || !password} type="submit">
              {busy ? "Signing in…" : "Sign in"}
            </Button>
          </div>
          <p className="faint" style={{ fontSize: 12, margin: 0 }}>
            Access is granted by the GRC backend and limited to authorized roles. The platform service
            token is not used to sign in and is never required here.
          </p>
        </form>
      </Card>
    </>
  );
}
