import { useNavigate } from "react-router";
import { Bell, LogOut, Menu, Search } from "lucide-react";
import s from "./shell.module.css";
import { ROLES, type Role } from "./nav";
import { useConfig } from "../config/ConfigContext";
import { useGrcExercise, useRedServices } from "../api/hooks";
import { usePendingApprovals } from "./status";
import { useAuth } from "./auth/AuthContext";

export function Topbar(props: { onMenu: () => void; onSearch: () => void; role: Role; onRole: (r: Role) => void }) {
  const c = useConfig();
  const nav = useNavigate();
  const auth = useAuth();
  const pending = usePendingApprovals();
  const svc = useRedServices();
  const ex = useGrcExercise();
  const lab = (svc.data ?? []).filter((x) => x.kind === "lab");
  const labUp = lab.length > 0 && lab.every((x) => x.up);
  const initials = c.userName.split(/\s+/).map((w) => w[0] ?? "").join("").slice(0, 2).toUpperCase();

  return (
    <header className={s.top}>
      <button className={s.iconBtn} onClick={props.onMenu} aria-label="Toggle navigation">
        <Menu />
      </button>
      <button className={s.searchBtn} onClick={props.onSearch} aria-label="Search (Ctrl+K)">
        <Search />
        <span className={s.hideSm}>Search pages, runs, alerts, incidents…</span>
        <kbd className={s.hideSm}>Ctrl K</kbd>
      </button>
      <span className={s.grow} />
      <span
        className={`${s.chip} ${c.mode === "integrated" ? s.chipPurple : ""} ${s.hideSm}`}
        title={c.mode === "integrated" ? "GRC answered /health: integrated mode" : "GRC not reachable: Red and Blue run standalone"}
      >
        {c.mode === "integrated" ? "Integrated" : "Standalone"}
        {c.mode === "integrated" && ex.data && <span className="mono">· {ex.data.exercise_run_id.slice(0, 8)}</span>}
      </span>
      {svc.data && (
        <span className={`${s.chip} ${labUp ? s.chipOk : s.chipBad} ${s.hideSm}`} title="Lab targets, TCP-checked by the Red service">
          <span className={`${s.dot} ${labUp ? s.dotOk : s.dotBad}`} />
          {labUp ? "Lab network up" : "Lab offline"}
        </span>
      )}
      <select
        className={`${s.role} ${s.hideSm}`}
        value={props.role}
        onChange={(e) => props.onRole(e.target.value as Role)}
        aria-label="Workspace view"
        title="Workspace view (a view filter; access control is E04, bonus scope)"
      >
        {ROLES.map((r) => (
          <option key={r.id} value={r.id}>
            {r.label}
          </option>
        ))}
      </select>
      <button className={s.iconBtn} onClick={() => nav("/blue/incidents")} aria-label={`${pending} incidents awaiting approval`} title="Incidents awaiting approval">
        <Bell />
        {pending > 0 && <span className={s.bellN}>{pending}</span>}
      </button>
      {auth.status === "authed" && auth.user && (
        <>
          <span className={`${s.chip} ${s.chipPurple} ${s.hideSm}`} title={`GRC session: ${auth.user.username} (${auth.role})`}>
            GRC · {auth.user.display_name} <span className="mono">({auth.role})</span>
          </span>
          <button className={s.iconBtn} onClick={() => void auth.logout()} aria-label="Sign out of GRC" title="Sign out of GRC">
            <LogOut />
          </button>
        </>
      )}
      <div className={s.user}>
        <div className={s.avatar} aria-hidden>
          {initials || "?"}
        </div>
        <div className={s.hideSm}>
          <b>{c.userName}</b>
          <span>{ROLES.find((r) => r.id === props.role)?.label}</span>
        </div>
      </div>
    </header>
  );
}
