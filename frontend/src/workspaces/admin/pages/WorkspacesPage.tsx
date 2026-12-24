import { Link } from "react-router";
import { Users } from "lucide-react";
import { ROLES, WORKSPACES } from "../../../app/nav";
import { Card, PageHeader, Pill } from "../../../design-system";
import s from "../admin.module.css";

/** The audited actions each role takes, and where the platform records them (verified against Red/Blue). */
const AUDITED: Record<string, { action: string; where: string }[]> = {
  "red-operator": [
    { action: "Start a campaign", where: "Red operator audit (campaign.start … campaign.end) in each run record" },
  ],
  "soc-analyst": [
    { action: "Approve / reject containment", where: "Blue incident history, with analyst_id and reason" },
    { action: "Roll back / resolve", where: "Blue incident history, with analyst_id" },
    { action: "Re-test virtual patch, ingest logs", where: "Blue incident history / ingest report" },
  ],
  ciso: [
    { action: "Sign risk acceptance or policy exception", where: "GRC (M11-03), once its port is bound" },
    { action: "Start / end exercise", where: "GRC EX-01" },
  ],
  admin: [{ action: "Change service URLs, mode, identity", where: "This browser only (Settings); not audited server-side" }],
};

export default function WorkspacesPage() {
  const roles = ROLES.filter((r) => r.id !== "all");
  return (
    <>
      <PageHeader title="Workspaces & Roles" subtitle="Distinct operational views for Red Operator, SOC Analyst, CISO/Risk Owner and Admin, and where each role's actions are audited." srs={["M01-06"]} />
      <div className={s.stack}>
        <div className={s.grid2}>
          {roles.map((r) => {
            const ws = WORKSPACES.filter((w) => w.roles.includes(r.id));
            return (
              <div key={r.id} className={s.roleCard}>
                <h4 style={{ margin: 0, display: "flex", gap: 8, alignItems: "center" }}><Users size={16} />{r.label}</h4>
                <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
                  {ws.map((w) => <Link key={w.id} to={w.pages[0]?.path ?? "/"}><Pill tone="slate">{w.label} · {w.pages.length}</Pill></Link>)}
                </div>
                <ul className="dim" style={{ margin: 0, paddingLeft: 18, fontSize: 12.5, lineHeight: 1.6 }}>
                  {(AUDITED[r.id] ?? []).map((a) => <li key={a.action}><b style={{ color: "var(--ink)" }}>{a.action}</b> — {a.where}</li>)}
                </ul>
              </div>
            );
          })}
        </div>
        <Card title="How separation works today">
          <p className={s.note}>
            The role switcher in the top bar narrows the sidebar to that role's workspaces. It is view separation, not access control: every service still
            accepts any caller its own configuration allows (Blue can require an analyst token). Enforced role-based access control is bonus scope E04.
            All audited actions are collected in the <Link to="/admin/audit">Audit Log</Link>.
          </p>
        </Card>
      </div>
    </>
  );
}
