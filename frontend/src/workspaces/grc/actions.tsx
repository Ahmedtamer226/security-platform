/**
 * M01-06: the CISO's GRC workflows. Every form is one real GRC endpoint: nothing is simulated,
 * GRC authorizes each request, and its answer (or refusal) is shown as it came back.
 * Signed out or standalone, no request is made and the forms stay disabled.
 */
import { useState, type FormEvent } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { PenLine } from "lucide-react";
import { z } from "zod";
import { ApiError, request } from "../../api/http";
import { useAuth } from "../../app/auth/AuthContext";
import { useConfig } from "../../config/ConfigContext";
import { Button, Card, Pill } from "../../design-system";
import { Field, inputClass } from "./shared";
import s from "./grc.module.css";

type Row = Record<string, unknown>;
export type Spec = {
  name: string; // "a.b" nests the value in the body
  label: string;
  kind?: "text" | "area" | "number" | "date" | "datetime" | "password" | "file" | "check" | "lines" | "select";
  options?: readonly string[];
  /** Fill a select from a GRC list: [path, id field, label fields…]. */
  from?: readonly [string, string, ...string[]];
  optional?: boolean;
  value?: string;
  hint?: string;
};
export type Workflow = {
  label: string;
  method: "GET" | "POST" | "PUT" | "PATCH";
  path: string; // {name} is replaced by the field of that name
  fields: Spec[];
  note?: string;
  multipart?: boolean;
  body?: (v: Row) => Row;
  /** Prefill the fields from the current record. */
  load?: string;
};

const rowsOf = (v: unknown): Row[] => (Array.isArray(v) ? v : Array.isArray((v as Row | null)?.items) ? ((v as Row).items as Row[]) : []);
const fill = (path: string, v: Row) => path.replace(/\{(\w+)\}/g, (_, k) => encodeURIComponent(String(v[k] ?? "")));

/** Typed form text -> the JSON GRC expects. Empty optional fields are left out. */
export function toPayload(flow: Workflow, values: Record<string, string>): { path: string; body: Row } {
  const flat: Row = {};
  for (const f of flow.fields) {
    const input = values[f.name] ?? f.value ?? "";
    const raw = f.kind === "password" ? input : input.trim();
    if (f.kind === "check") flat[f.name] = raw === "true";
    else if (raw === "") continue;
    else if (f.kind === "number") flat[f.name] = Number(raw);
    else if (f.kind === "datetime") flat[f.name] = new Date(raw).toISOString();
    else if (f.kind === "lines") flat[f.name] = raw.split(/[\n,]+/).map((x) => x.trim()).filter(Boolean);
    else flat[f.name] = raw;
  }
  const used = new Set([...flow.path.matchAll(/\{(\w+)\}/g)].map((m) => m[1]));
  const body: Row = {};
  for (const [key, value] of Object.entries(flat)) {
    if (used.has(key)) continue;
    const [head, tail] = key.split(".");
    if (tail) body[head!] = { ...(body[head!] as Row | undefined), [tail]: value };
    else body[key] = value;
  }
  return { path: fill(flow.path, flat), body: flow.body ? flow.body(body) : body };
}

/** GRC's answer as tables and key/value lines; no interpretation, so nothing is overstated. */
export function Result({ value }: { value: unknown }) {
  if (value === null || value === undefined || value === "") return <span className="faint">—</span>;
  if (typeof value !== "object") return <span style={{ whiteSpace: "pre-wrap" }}>{String(value)}</span>;
  if (Array.isArray(value)) {
    if (value.length === 0) return <span className="faint">none</span>;
    if (typeof value[0] !== "object") return <span>{value.join(", ")}</span>;
    const cols = [...new Set(value.flatMap((r) => Object.keys(r as Row)))];
    return (
      <div style={{ overflowX: "auto", maxHeight: 420 }}>
        <table className={s.ghostTable}>
          <thead><tr>{cols.map((c) => <th key={c}>{c}</th>)}</tr></thead>
          <tbody>
            {value.slice(0, 200).map((r, i) => (
              <tr key={i} style={{ borderBottom: "1px solid var(--line-soft)", verticalAlign: "top" }}>
                {cols.map((c) => <td key={c} style={{ padding: "6px 10px" }}><Result value={(r as Row)[c]} /></td>)}
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    );
  }
  return (
    <div style={{ display: "grid", gap: 4 }}>
      {Object.entries(value as Row).map(([k, v]) => <div key={k}><span className="dim">{k}: </span><Result value={v} /></div>)}
    </div>
  );
}

function useGrcCall() {
  const c = useConfig();
  const auth = useAuth();
  const token = auth.token ?? "";
  const ready = c.mode === "integrated" && !!token;
  const call = async (method: Workflow["method"], path: string, body?: Row | FormData) => {
    try {
      return await request(`${c.urls.grc}/api/v1${path}`, z.unknown(), {
        method, body, headers: { Authorization: `Bearer ${token}` }, timeoutMs: 180_000, // local LLM drafting is slow
      });
    } catch (e) {
      if (e instanceof ApiError && e.status === 401) auth.onAuthError(401);
      throw e;
    }
  };
  return { ready, call };
}

function Choice(props: { spec: Spec; value: string; onChange: (v: string) => void }) {
  const { ready, call } = useGrcCall();
  const [path, id, ...labels] = props.spec.from ?? ["", ""];
  const q = useQuery({ queryKey: ["grc-choice", path], queryFn: () => call("GET", path), enabled: ready && !!path, retry: false });
  const options = props.spec.from
    ? rowsOf(q.data).filter((r) => r[id]).map((r) => ({ value: String(r[id]), label: labels.map((l) => r[l]).filter(Boolean).join(" · ") || String(r[id]).slice(0, 8) }))
    : (props.spec.options ?? []).map((o) => ({ value: o, label: o }));
  return (
    <select className={inputClass()} value={props.value} onChange={(e) => props.onChange(e.target.value)}>
      <option value="">{q.isError ? "could not load the list" : "—"}</option>
      {options.map((o) => <option key={o.value} value={o.value}>{o.label}</option>)}
    </select>
  );
}

function WorkflowForm({ flow }: { flow: Workflow }) {
  const { ready, call } = useGrcCall();
  const cache = useQueryClient();
  const [values, setValues] = useState<Record<string, string>>({});
  const [file, setFile] = useState<File | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [done, setDone] = useState<{ value: unknown } | null>(null);
  const value = (f: Spec) => values[f.name] ?? f.value ?? "";
  const set = (name: string, v: string) => setValues((o) => ({ ...o, [name]: v }));
  const missing = flow.fields.some((f) => !f.optional && (f.kind === "file" ? !file : f.kind === "check" ? f.name === "confirm" && value(f) !== "true" : value(f).trim() === ""));

  const run = async (work: () => Promise<void>) => {
    setBusy(true);
    setError(null);
    try {
      await work();
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  };
  const submit = (e: FormEvent) => {
    e.preventDefault();
    setDone(null);
    void run(async () => {
      const { path, body } = toPayload(flow, values);
      // Each signature requires fresh confirmation, even after a rejected request.
      if (flow.fields.some((f) => f.kind === "password")) {
        setValues((old) => ({ ...old, password: "", confirm: "" }));
      }
      delete body.confirm; // a signature checkbox on screen, not part of the request
      let payload: Row | FormData | undefined = flow.method === "GET" ? undefined : body;
      if (flow.multipart) {
        const form = new FormData();
        for (const [k, v] of Object.entries(body)) form.append(k, String(v));
        if (file) form.append("file", file);
        payload = form;
      }
      setDone({ value: await call(flow.method, path, payload) });
      if (flow.method !== "GET") {
        await cache.invalidateQueries({ queryKey: ["grc-read"] });
        await cache.invalidateQueries({ queryKey: ["grc-choice"] });
      }
    });
  };
  const load = () => void run(async () => {
    const record = (await call("GET", toPayload({ ...flow, path: flow.load! }, values).path)) as Row;
    setValues((o) => ({ ...o, ...Object.fromEntries(flow.fields.filter((f) => typeof record[f.name] === "string").map((f) => [f.name, record[f.name] as string])) }));
  });

  return (
    <form onSubmit={submit} className={s.stack} style={{ gap: 12 }}>
      {flow.note && <p className={s.note}>{flow.note}</p>}
      {flow.fields.map((f) => (
        f.kind === "check" ? (
          <label key={f.name} className={s.check}>
            <input type="checkbox" checked={value(f) === "true"} onChange={(e) => set(f.name, String(e.target.checked))} />
            {f.label}
          </label>
        ) : (
          <Field key={f.name} label={f.optional ? `${f.label} (optional)` : f.label} hint={f.hint}>
            {f.kind === "file" ? (
              <input type="file" accept=".pdf" onChange={(e) => setFile(e.target.files?.[0] ?? null)} />
            ) : f.kind === "select" ? (
              <Choice spec={f} value={value(f)} onChange={(v) => set(f.name, v)} />
            ) : f.kind === "area" || f.kind === "lines" ? (
              <textarea className={inputClass()} rows={f.kind === "area" ? 4 : 2} value={value(f)} onChange={(e) => set(f.name, e.target.value)} />
            ) : (
              <input className={inputClass()} type={f.kind === "datetime" ? "datetime-local" : f.kind ?? "text"} autoComplete={f.kind === "password" ? "current-password" : "off"} value={value(f)} onChange={(e) => set(f.name, e.target.value)} />
            )}
          </Field>
        )
      ))}
      <div className={s.formFoot}>
        <Button variant="primary" type="submit" disabled={!ready || busy || missing}>{busy ? "Waiting for GRC…" : flow.label}</Button>
        {flow.load && <Button type="button" disabled={!ready || busy} onClick={load}>Load current</Button>}
        {!ready && <span className="dim" style={{ fontSize: 12 }}>Not connected: needs integrated mode and a GRC sign-in.</span>}
      </div>
      {error && <span className={s.fieldError} role="alert">{error}</span>}
      {done && (
        <div role="status" style={{ fontSize: 12.5 }}>
          <Pill tone="ok" dot>GRC answered</Pill>
          <div style={{ marginTop: 8 }}><Result value={done.value} /></div>
        </div>
      )}
    </form>
  );
}

/** A card holding one workflow at a time, chosen from a list. */
export function Workflows({ title, flows }: { title: string; flows: Workflow[] }) {
  const [label, setLabel] = useState(flows[0]!.label);
  const flow = flows.find((f) => f.label === label) ?? flows[0]!;
  return (
    <Card title={title} icon={<PenLine />}>
      <div className={s.stack} style={{ gap: 12 }}>
        {flows.length > 1 && (
          <Field label="Action">
            <select className={inputClass()} value={label} onChange={(e) => setLabel(e.target.value)}>
              {flows.map((f) => <option key={f.label} value={f.label}>{f.label}</option>)}
            </select>
          </Field>
        )}
        <WorkflowForm key={flow.label} flow={flow} />
      </div>
    </Card>
  );
}
