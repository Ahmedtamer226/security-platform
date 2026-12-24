import { useState, type ReactNode } from "react";
import { Info, Upload } from "lucide-react";
import { isConnected } from "../../api/ports/adapter";
import { PORTS, type PortId } from "../../api/ports/registry";
import { useConfig } from "../../config/ConfigContext";
import { AwaitingBackend, Button, Card } from "../../design-system";
import s from "./grc.module.css";

/** One line at the top of every GRC page: what is live, what waits for GRC, and why. */
export function GrcBanner() {
  const c = useConfig();
  return (
    <div className={s.banner} role="note">
      <Info size={16} />
      <div>
        {c.mode === "standalone" ? (
          <><b>Standalone mode:</b> GRC is never called (Standards §3). </>
        ) : (
          <><b>Integrated mode:</b> GRC answers <code>/health</code>, but its <code>openapi.yaml</code> is not published, so no GRC route beyond API-01 and EX-01 is used. </>
        )}
        Panels marked with a port show their final layout and fill in once that port is bound. Red and Blue evidence shown here is live.
      </div>
    </div>
  );
}

export function PortTag({ port }: { port: PortId | string }) {
  const on = isConnected(port as PortId);
  return (
    <span className={`${s.portTag} ${on ? s.portTagOn : ""}`} title={on ? "connected" : "not connected: awaiting GRC openapi.yaml"}>
      <i />
      {port}
    </span>
  );
}

/**
 * A panel fed by a GRC port. Until the port is bound it shows the awaiting state (and, for tables,
 * the real column layout); never sample rows.
 */
export function PortCard(props: { port: PortId; title: ReactNode; icon?: ReactNode; what: ReactNode; columns?: string[]; actions?: ReactNode; children?: ReactNode }) {
  const p = PORTS[props.port];
  return (
    <Card title={props.title} icon={props.icon} actions={<>{props.actions}<PortTag port={props.port} /></>} flush={!!props.columns}>
      {props.columns && (
        <div style={{ overflowX: "auto" }}>
          <table className={s.ghostTable}>
            <thead><tr>{props.columns.map((c) => <th key={c}>{c}</th>)}</tr></thead>
          </table>
        </div>
      )}
      <div style={props.columns ? { padding: 14 } : undefined}>
        <AwaitingBackend compact port={props.port} srs={p.srs}>{props.what}</AwaitingBackend>
      </div>
      {props.children}
    </Card>
  );
}

export function Field(props: { label: string; hint?: ReactNode; error?: string | null; children: ReactNode }) {
  return (
    <label className={s.field}>
      <span className={s.fieldLabel}>{props.label}</span>
      {props.children}
      {props.error ? <span className={s.fieldError} role="alert">{props.error}</span> : props.hint ? <span className={s.fieldHint}>{props.hint}</span> : null}
    </label>
  );
}

export const inputClass = (bad?: boolean) => `${s.input} ${bad ? s.inputBad : ""}`;

/** Submit for a port-backed form: enabled only when the form is valid AND the port is bound. */
export function PortSubmit(props: { port: PortId; label: string; valid: boolean; onSubmit?: () => void; icon?: ReactNode }) {
  const on = isConnected(props.port);
  return (
    <div className={s.formFoot}>
      <Button variant="primary" icon={props.icon} disabled={!on || !props.valid} onClick={props.onSubmit} title={on ? undefined : `${props.port} is not connected yet`}>
        {props.label}
      </Button>
      {!on && <span className="dim" style={{ fontSize: 12 }}>Saving is enabled when <span className="mono">{props.port}</span> is bound to GRC.</span>}
    </div>
  );
}

/** File picker with client-side type/size checks (the file is never uploaded while the port is unbound). */
export function FilePick(props: { accept: string; label: string; maxMb: number; onFile: (f: File | null, error: string | null) => void }) {
  const [over, setOver] = useState(false);
  const pick = (f: File | undefined) => {
    if (!f) return props.onFile(null, null);
    const ext = props.accept.split(",").map((x) => x.trim().toLowerCase());
    const ok = ext.some((e) => f.name.toLowerCase().endsWith(e));
    if (!ok) return props.onFile(null, `Expected ${props.accept} file`);
    if (f.size > props.maxMb * 1024 * 1024) return props.onFile(null, `File is larger than ${props.maxMb} MB`);
    props.onFile(f, null);
  };
  return (
    <label
      className={`${s.drop} ${over ? s.dropOn : ""}`}
      onDragOver={(e) => { e.preventDefault(); setOver(true); }}
      onDragLeave={() => setOver(false)}
      onDrop={(e) => { e.preventDefault(); setOver(false); pick(e.dataTransfer.files[0]); }}
    >
      <Upload size={20} style={{ color: "var(--purple)" }} />
      <div style={{ marginTop: 6 }}>{props.label}</div>
      <div className="faint" style={{ fontSize: 11.5 }}>{props.accept} · up to {props.maxMb} MB · drop here or click</div>
      <input type="file" accept={props.accept} onChange={(e) => pick(e.target.files?.[0])} />
    </label>
  );
}
