import { z } from "zod";

/**
 * Runtime configuration: public/config.json, then the browser's own overrides (Admin → Settings).
 * mode "auto" resolves to integrated when GRC answers GET /health, else standalone.
 */
const Urls = z.object({ red: z.string().url(), blue: z.string().url(), grc: z.string().url() });
const FileConfig = z.object({
  mode: z.enum(["auto", "standalone", "integrated"]).default("auto"),
  standalone: Urls,
  integrated: Urls,
  pollSeconds: z.number().int().min(5).max(300).default(15),
});
export type FileConfig = z.infer<typeof FileConfig>;

export const Overrides = z
  .object({
    mode: z.enum(["auto", "standalone", "integrated"]),
    red: z.string().url(),
    blue: z.string().url(),
    grc: z.string().url(),
    analystId: z.string().min(1),
    analystToken: z.string(),
    serviceToken: z.string(),
    userName: z.string().min(1),
  })
  .partial();
export type Overrides = z.infer<typeof Overrides>;

export type Mode = "standalone" | "integrated";
export type AppConfig = {
  mode: Mode;
  modeSource: "auto" | "config" | "override";
  urls: { red: string; blue: string; grc: string };
  pollMs: number;
  analystId: string;
  analystToken: string;
  /** X-Service-Token for GRC calls (Standards §4); empty in standalone. */
  serviceToken: string;
  userName: string;
};

const OVERRIDE_KEY = "secplat.overrides";

export function readOverrides(): Overrides {
  try {
    const parsed = Overrides.safeParse(JSON.parse(localStorage.getItem(OVERRIDE_KEY) ?? "{}"));
    return parsed.success ? parsed.data : {};
  } catch {
    return {};
  }
}

export function writeOverrides(o: Overrides) {
  localStorage.setItem(OVERRIDE_KEY, JSON.stringify(Overrides.parse(o)));
}

const trim = (u: string) => u.replace(/\/+$/, "");

async function grcHealthy(url: string): Promise<boolean> {
  try {
    const r = await fetch(`${trim(url)}/health`, { signal: AbortSignal.timeout(1500) });
    return r.ok;
  } catch {
    return false;
  }
}

/** Pure part of mode resolution, unit-tested. */
export function resolveConfig(file: FileConfig, o: Overrides, grcUp: boolean): AppConfig {
  const requested = o.mode ?? file.mode;
  const mode: Mode = requested === "auto" ? (grcUp ? "integrated" : "standalone") : requested;
  const base = file[mode];
  return {
    mode,
    modeSource: o.mode ? "override" : file.mode === "auto" ? "auto" : "config",
    urls: { red: trim(o.red ?? base.red), blue: trim(o.blue ?? base.blue), grc: trim(o.grc ?? base.grc) },
    pollMs: file.pollSeconds * 1000,
    analystId: o.analystId ?? "soc-analyst-01",
    analystToken: o.analystToken ?? "",
    serviceToken: o.serviceToken ?? "",
    userName: o.userName ?? "Security Analyst",
  };
}

export async function loadConfig(): Promise<AppConfig> {
  const r = await fetch("/config.json", { cache: "no-store" });
  if (!r.ok) throw new Error(`config.json: HTTP ${r.status}`);
  const file = FileConfig.parse(await r.json());
  const o = readOverrides();
  const requested = o.mode ?? file.mode;
  const grcUrl = o.grc ?? file.integrated.grc;
  const up = requested === "auto" ? await grcHealthy(grcUrl) : false;
  return resolveConfig(file, o, up);
}
