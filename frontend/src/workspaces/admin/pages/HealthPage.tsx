import { Activity, Server } from "lucide-react";
import { useHealth, useRedServices } from "../../../api/hooks";
import { useConfig } from "../../../config/ConfigContext";
import { Card, Loading, PageHeader, Pill } from "../../../design-system";
import { Dot } from "../shared";
import s from "../admin.module.css";

export default function HealthPage() {
  const c = useConfig();
  const red = useHealth("red");
  const blue = useHealth("blue");
  const grc = useHealth("grc");
  const svc = useRedServices();
  const row = (name: string, url: string, q: typeof red, extra?: React.ReactNode) => (
    <div className={s.svc} key={name}>
      <Dot up={q.isPending && q.fetchStatus === "idle" ? null : q.data ?? null} />
      <div><b>{name}</b> <span className="mono dim" style={{ fontSize: 12 }}>{url}/health</span>{extra}</div>
      {q.fetchStatus === "idle" && q.isPending ? <Pill tone="slate">not checked</Pill> : q.data ? <Pill tone="ok">up</Pill> : q.isPending ? <Pill tone="slate">checking</Pill> : <Pill tone="bad">down</Pill>}
    </div>
  );
  return (
    <>
      <PageHeader title="System Health" subtitle="Each platform service's /health, and the dependencies Red checks for itself (LLM and lab)." srs={["M01-02"]} />
      <div className={s.grid2}>
        <Card title="Platform services" icon={<Activity />} subtitle={`polled every ${c.pollMs / 1000} s`}>
          {row("Red API", c.urls.red, red)}
          {row("Blue API", c.urls.blue, blue)}
          {row("GRC API", c.urls.grc, grc, c.mode === "standalone" ? <div className="dim" style={{ fontSize: 12 }}>Standalone mode never calls GRC (Standards §3).</div> : null)}
        </Card>
        <Card title="Dependencies" icon={<Server />} subtitle="GET /api/v1/red/services">
          {!red.data ? <p className={s.note}>Shown when the Red API is up.</p> : svc.isPending ? <Loading compact /> : svc.isError ? <p className={s.note}>Red could not report its dependencies.</p> : (
            (svc.data ?? []).map((d) => (
              <div className={s.svc} key={d.name}>
                <Dot up={d.up} />
                <div>
                  <b>{d.name}</b> <Pill tone="slate">{d.kind}</Pill> <span className="mono dim" style={{ fontSize: 12 }}>{d.endpoint}</span>
                  {d.models?.length ? <div className="dim" style={{ fontSize: 12 }}>models: <span className="mono">{d.models.join(", ")}</span></div> : null}
                  {d.error ? <div style={{ fontSize: 12, color: "var(--bad)" }}>{d.error}</div> : null}
                </div>
                <span className="mono dim" style={{ fontSize: 12 }}>{d.up ? `${d.latency_ms ?? "?"} ms` : "down"}</span>
              </div>
            ))
          )}
          <p className={s.note} style={{ marginTop: 8 }}>Blue exposes no dependency check; its own state is its /health above.</p>
        </Card>
      </div>
    </>
  );
}
