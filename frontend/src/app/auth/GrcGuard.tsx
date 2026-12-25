import type { ReactNode } from "react";
import { Info, LogOut } from "lucide-react";
import { Button, Card, Loading, PageHeader, Unauthorized } from "../../design-system";
import { useConfig } from "../../config/ConfigContext";
import { useAuth } from "./AuthContext";
import { LoginPanel } from "./LoginPanel";

/**
 * Gate for every /grc/* route (Increment 1).
 *
 * - Standalone mode: GRC is never called (Standards §3), so there is nothing to sign in to.
 * - Integrated + no session: show the sign-in panel instead of the business page.
 * - Integrated + session but role not permitted: show the unauthorized state (the backend is the
 *   real gate; this only avoids rendering a page the role cannot use).
 * - Integrated + permitted: render the page unchanged.
 *
 * No GRC port is bound and no GRC business endpoint is called here; only /auth/* is used.
 */
export function GrcGuard({ children }: { children: ReactNode }) {
  const config = useConfig();
  const auth = useAuth();

  if (config.mode !== "integrated") {
    return (
      <>
        <PageHeader title="GRC Hub" subtitle="Governance, Risk & Compliance" />
        <Card title="GRC runs in integrated mode only" icon={<Info />}>
          <p className="dim" style={{ marginTop: 0 }}>
            The platform is in <b>standalone</b> mode: Red and Blue run without GRC, and no GRC
            endpoint is contacted (Shared Technical Standards §3). Sign-in becomes available when GRC
            answers its health check and the platform switches to integrated mode.
          </p>
        </Card>
      </>
    );
  }

  if (auth.status === "authenticating") return <Loading label="Signing in…" />;

  if (auth.status !== "authed" || !auth.user) return <LoginPanel />;

  if (!auth.canAccessGrc) {
    return (
      <>
        <PageHeader
          title="GRC Hub"
          subtitle={`Signed in as ${auth.user.display_name}`}
          actions={
            <Button icon={<LogOut />} onClick={() => void auth.logout()}>
              Sign out
            </Button>
          }
        />
        <Unauthorized
          role={auth.role}
          need="The GRC Hub is limited to CISO and administrator roles. Sign in with an authorized account."
        />
      </>
    );
  }

  return <>{children}</>;
}
