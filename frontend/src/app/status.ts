import { useConfig } from "../config/ConfigContext";
import { useHealth, useRedServices, useBlueIncidents } from "../api/hooks";

export type SvcState = "ok" | "bad" | "unknown" | "absent";
export type SvcRow = { id: string; name: string; role: string; endpoint: string; state: SvcState; detail: string };

/** Every service the platform depends on, from real checks only. GRC counts only in integrated mode. */
export function useServiceRows(): SvcRow[] {
  const c = useConfig();
  const red = useHealth("red");
  const blue = useHealth("blue");
  const grc = useHealth("grc");
  const svc = useRedServices();
  const st = (q: { data?: boolean; isPending: boolean }): SvcState => (q.isPending ? "unknown" : q.data ? "ok" : "bad");
  const rows: SvcRow[] = [
    { id: "red", name: "Red Team API", role: "campaigns, recon, findings", endpoint: c.urls.red, state: st(red), detail: red.data ? "healthy" : red.isPending ? "checking" : "no answer" },
    { id: "blue", name: "Blue Team API", role: "detection, XAI, SOAR", endpoint: c.urls.blue, state: st(blue), detail: blue.data ? "healthy" : blue.isPending ? "checking" : "no answer" },
  ];
  const label: Record<string, [string, string]> = {
    ollama: ["Ollama (local LLM)", "A-03 planner"],
    "lab-vulnapp": ["Lab target", "isolated lab app"],
    "lab-oob-listener": ["Lab OOB listener", "blind-SSRF callbacks"],
  };
  if (red.data && svc.data) {
    for (const s of svc.data) {
      const [name, role] = label[s.name] ?? [s.name, s.kind];
      rows.push({
        id: s.name, name, role, endpoint: s.endpoint, state: s.up ? "ok" : "bad",
        detail: s.up ? (s.models ? s.models.join(", ") || "no models pulled" : `${s.latency_ms ?? "?"} ms`) : (s.error ?? "down"),
      });
    }
  } else {
    rows.push({ id: "ollama", name: "Ollama (local LLM)", role: "checked through the Red service", endpoint: "—", state: "unknown", detail: red.data ? "checking" : "Red service offline" });
  }
  rows.push(
    c.mode === "integrated"
      ? { id: "grc", name: "GRC Hub API", role: "API-01/03/04, EX-01", endpoint: c.urls.grc, state: st(grc), detail: grc.data ? "healthy" : "no answer" }
      : { id: "grc", name: "GRC Hub API", role: "API-01/03/04, EX-01", endpoint: c.urls.grc, state: "absent", detail: "standalone mode: not connected" },
  );
  return rows;
}

export function usePendingApprovals(): number {
  const inc = useBlueIncidents();
  return (inc.data ?? []).filter((i) => i.status === "pending_approval").length;
}
