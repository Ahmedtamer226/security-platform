import type { ReactNode } from "react";
import { LogOut } from "lucide-react";
import { useConfig } from "../../config/ConfigContext";
import { Button, Loading, PageHeader, Unauthorized } from "../../design-system";
import { mayOpenWorkspace, type WorkspaceId } from "../nav";
import { useAuth } from "./AuthContext";
import { LoginPanel } from "./LoginPanel";

/** Integrated mode: the Red, SOC and Admin workspaces open only for a signed-in role that
 *  works there (SRS M01-06). Standalone mode has no identities, so everything stays open. */
export function WorkspaceGuard({ workspace, children }: { workspace: WorkspaceId; children: ReactNode }) {
  const config = useConfig();
  const auth = useAuth();
  if (config.mode !== "integrated") return <>{children}</>;
  if (auth.status === "authenticating") return <Loading label="Signing in…" />;
  if (auth.status !== "authed" || !auth.user) return <LoginPanel />;
  if (mayOpenWorkspace(auth.role, workspace)) return <>{children}</>;
  return (
    <>
      <PageHeader
        title="Not your workspace"
        subtitle={`Signed in as ${auth.user.display_name}`}
        actions={<Button icon={<LogOut />} onClick={() => void auth.logout()}>Sign out</Button>}
      />
      <Unauthorized role={auth.role} need="Your role does not work in this workspace. Sign in with an account that does." />
    </>
  );
}
