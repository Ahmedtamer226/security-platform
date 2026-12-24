import { useEffect, useState } from "react";
import { Outlet, useLocation } from "react-router";
import s from "./shell.module.css";
import { Sidebar } from "./Sidebar";
import { Topbar } from "./Topbar";
import { CommandPalette } from "./CommandPalette";
import { workspaceOf, type Role } from "./nav";

const narrow = () => window.matchMedia("(max-width: 900px)").matches;

export function AppShell() {
  const loc = useLocation();
  const [collapsed, setCollapsed] = useState(() => localStorage.getItem("secplat.collapsed") === "1");
  const [mobileOpen, setMobileOpen] = useState(false);
  const [palette, setPalette] = useState(false);
  const [role, setRole] = useState<Role>(() => (localStorage.getItem("secplat.role") as Role | null) ?? "all");

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        setPalette(true);
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);

  useEffect(() => {
    window.scrollTo(0, 0);
  }, [loc.pathname]);

  const onMenu = () => {
    if (narrow()) setMobileOpen((o) => !o);
    else
      setCollapsed((c) => {
        localStorage.setItem("secplat.collapsed", c ? "0" : "1");
        return !c;
      });
  };
  const onRole = (r: Role) => {
    setRole(r);
    localStorage.setItem("secplat.role", r);
  };

  return (
    <div className={[s.app, collapsed ? s.collapsed : "", mobileOpen ? s.mobileOpen : ""].join(" ")}>
      <Sidebar role={role} onNavigate={() => setMobileOpen(false)} />
      <div className={s.scrim} onClick={() => setMobileOpen(false)} />
      <div className={s.main} data-ws={workspaceOf(loc.pathname)}>
        <Topbar onMenu={onMenu} onSearch={() => setPalette(true)} role={role} onRole={onRole} />
        <div className={s.wsBar} />
        <main className={s.content}>
          <Outlet />
        </main>
      </div>
      {palette && <CommandPalette onClose={() => setPalette(false)} />}
    </div>
  );
}
