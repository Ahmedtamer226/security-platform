import { useEffect, useRef, useState, type CSSProperties } from "react";
import { NavLink, useLocation } from "react-router";
import { ChevronDown } from "lucide-react";
import s from "./shell.module.css";
import { mayOpenWorkspace, WORKSPACES, type Role } from "./nav";
import { useAuth } from "./auth/AuthContext";
import { useConfig } from "../config/ConfigContext";
import { ICONS } from "./icons";
import { Logo } from "./Logo";
import { usePendingApprovals, useServiceRows } from "./status";

const WS_COLOR: Record<string, string> = {
  dashboard: "var(--blue)", red: "var(--red)", blue: "var(--blue)", grc: "var(--purple)", admin: "var(--green)",
};
const BUILT = new Set(["5.1", "5.2", "5.3", "5.4", "5.5"]);

export function Sidebar({ role, onNavigate }: { role: Role; onNavigate: () => void }) {
  const [closed, setClosed] = useState<Record<string, boolean>>(() => JSON.parse(localStorage.getItem("secplat.navClosed") ?? "{}"));
  const pending = usePendingApprovals();
  const auth = useAuth();
  const integrated = useConfig().mode === "integrated";
  const navRef = useRef<HTMLElement>(null);
  const loc = useLocation();
  useEffect(() => {
    navRef.current?.querySelector('[aria-current="page"]')?.scrollIntoView({ block: "nearest" });
  }, [loc.pathname]);
  const rows = useServiceRows().filter((r) => r.state === "ok" || r.state === "bad");
  const up = rows.filter((r) => r.state === "ok").length;
  const dot = !rows.length ? "" : up === rows.length ? s.dotOk : up ? s.dotWarn : s.dotBad;

  const toggle = (id: string) => {
    const next = { ...closed, [id]: !closed[id] };
    setClosed(next);
    localStorage.setItem("secplat.navClosed", JSON.stringify(next));
  };

  return (
    <aside className={s.side} aria-label="Main navigation">
      <div className={s.brand}>
        <Logo />
        <div className={s.brandText}>
          <b>Security Platform</b>
          <span>Red · Blue · GRC</span>
        </div>
      </div>
      <nav className={s.nav} ref={navRef}>
        {WORKSPACES.filter((w) => (role === "all" || w.roles.includes(role)) && (!integrated || !auth.role || mayOpenWorkspace(auth.role, w.id))).map((w) => (
          <div key={w.id} className={`${s.group} ${closed[w.id] ? s.groupClosed : ""}`} style={{ "--g": WS_COLOR[w.id] } as CSSProperties}>
            {w.id !== "dashboard" && (
              <button className={s.groupHead} onClick={() => toggle(w.id)} aria-expanded={!closed[w.id]} title={w.label}>
                <i />
                <span>{w.label}</span>
                <ChevronDown />
              </button>
            )}
            <div className={s.links}>
              {w.pages.map((p) => {
                const Icon = ICONS[p.icon] ?? ICONS.LayoutDashboard!;
                return (
                  <NavLink
                    key={p.path}
                    to={p.path}
                    end
                    onClick={onNavigate}
                    title={p.title}
                    className={({ isActive }) => `${s.link} ${isActive ? s.active : ""}`}
                  >
                    <Icon />
                    <span className={s.linkLabel}>{p.title}</span>
                    {p.path === "/blue/incidents" && pending > 0 ? (
                      <b className={s.badge} aria-label={`${pending} awaiting approval`}>{pending}</b>
                    ) : (
                      !BUILT.has(p.increment) && <span className={s.soon} title={`Delivered in increment ${p.increment}`}>{p.increment}</span>
                    )}
                  </NavLink>
                );
              })}
            </div>
          </div>
        ))}
      </nav>
      <div className={s.sysbox} title="Live /health checks">
        <span className={`${s.dot} ${dot}`} />
        <div>
          <b>System Status</b>
          <span>{rows.length ? `${up}/${rows.length} services online` : "checking…"}</span>
        </div>
      </div>
    </aside>
  );
}
