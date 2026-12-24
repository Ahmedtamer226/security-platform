import { useState } from "react";
import { RotateCcw, Save, Settings2 } from "lucide-react";
import { readOverrides, writeOverrides } from "../../../config/config";
import { useConfig } from "../../../config/ConfigContext";
import { Button, Card, KeyValue, PageHeader, Pill, Select, useFeedback } from "../../../design-system";
import { validateSettings, type SettingsForm } from "../derive";
import { Field, inputClass } from "../shared";
import s from "../admin.module.css";

const OVERRIDE_KEY = "secplat.overrides";

export default function SettingsPage() {
  const c = useConfig();
  const fb = useFeedback();
  const stored = readOverrides();
  const [f, setF] = useState<SettingsForm>({
    mode: stored.mode ?? "",
    red: stored.red ?? "",
    blue: stored.blue ?? "",
    grc: stored.grc ?? "",
    analystId: stored.analystId ?? "",
    analystToken: stored.analystToken ?? "",
    serviceToken: stored.serviceToken ?? "",
    userName: stored.userName ?? "",
  });
  const v = validateSettings(f);
  const canon = (o: object) => JSON.stringify(Object.entries(o).sort(([a], [b]) => a.localeCompare(b)));
  const changed = !!v.overrides && canon(v.overrides) !== canon(stored);
  const set = (k: keyof SettingsForm) => (e: React.ChangeEvent<HTMLInputElement>) => setF({ ...f, [k]: e.target.value });

  const save = async () => {
    if (!v.overrides) return;
    if (!(await fb.confirm({ title: "Save settings", body: "The settings are stored in this browser only, then the app reloads to apply them.", confirm: "Save and reload" }))) return;
    writeOverrides(v.overrides);
    window.location.reload();
  };
  const reset = async () => {
    if (!(await fb.confirm({ title: "Reset to config.json", body: "Removes every override stored in this browser, including tokens, then reloads.", confirm: "Reset", danger: true }))) return;
    localStorage.removeItem(OVERRIDE_KEY);
    window.location.reload();
  };

  return (
    <>
      <PageHeader title="Settings" subtitle="Service URLs, operating mode and analyst identity. Stored in this browser only; empty fields use public/config.json." />
      <div className={s.wide}>
        <Card title="Overrides" icon={<Settings2 />}>
          <div className={s.stack}>
            <Select
              label="Mode"
              value={f.mode}
              onChange={(m) => setF({ ...f, mode: m })}
              options={[
                { value: "", label: "From config.json" },
                { value: "auto", label: "Auto (integrated when GRC /health answers)" },
                { value: "standalone", label: "Standalone (never call GRC)" },
                { value: "integrated", label: "Integrated" },
              ]}
            />
            <div className={s.formRow}>
              <Field label="Red API URL" hint={`now ${c.urls.red}`} error={v.errors.red}><input className={inputClass(!!v.errors.red)} value={f.red} onChange={set("red")} placeholder={c.urls.red} /></Field>
              <Field label="Blue API URL" hint={`now ${c.urls.blue}`} error={v.errors.blue}><input className={inputClass(!!v.errors.blue)} value={f.blue} onChange={set("blue")} placeholder={c.urls.blue} /></Field>
              <Field label="GRC API URL" hint={`now ${c.urls.grc}`} error={v.errors.grc}><input className={inputClass(!!v.errors.grc)} value={f.grc} onChange={set("grc")} placeholder={c.urls.grc} /></Field>
            </div>
            <div className={s.formRow}>
              <Field label="Display name" hint="shown in the top bar and on CISO sign-offs" error={v.errors.userName}><input className={inputClass(!!v.errors.userName)} value={f.userName} onChange={set("userName")} placeholder={c.userName} /></Field>
              <Field label="Analyst ID" hint="recorded by Blue on every approve/reject/rollback/resolve" error={v.errors.analystId}><input className={inputClass(!!v.errors.analystId)} value={f.analystId} onChange={set("analystId")} placeholder={c.analystId} /></Field>
            </div>
            <div className={s.formRow}>
              <Field label="Blue analyst token" hint="sent as X-Analyst-Token when Blue sets BLUE_ANALYST_TOKEN"><input type="password" autoComplete="off" className={inputClass()} value={f.analystToken} onChange={set("analystToken")} /></Field>
              <Field label="Service token" hint="sent as X-Service-Token to GRC and Red (Standards §4); Red needs it whenever its ADMIN_SERVICE_TOKEN is set"><input type="password" autoComplete="off" className={inputClass()} value={f.serviceToken} onChange={set("serviceToken")} /></Field>
            </div>
            <p className={s.note}>Tokens are kept in this browser's local storage in plain text. Use lab tokens only, and reset before handing the machine to someone else.</p>
          </div>
          <div className={s.foot}>
            <Button variant="primary" icon={<Save size={15} />} disabled={!changed} onClick={save}>Save and reload</Button>
            <Button icon={<RotateCcw size={15} />} onClick={reset}>Reset to config.json</Button>
          </div>
        </Card>
        <Card title="In effect now">
          <KeyValue
            rows={[
              ["Mode", <><Pill tone={c.mode === "integrated" ? "ok" : "slate"}>{c.mode}</Pill> <span className="dim">from {c.modeSource}</span></>],
              ["Red", <span className="mono">{c.urls.red}</span>],
              ["Blue", <span className="mono">{c.urls.blue}</span>],
              ["GRC", <span className="mono">{c.urls.grc}</span>],
              ["Polling", `every ${c.pollMs / 1000} s`],
              ["Analyst ID", <span className="mono">{c.analystId}</span>],
              ["Analyst token", c.analystToken ? "set" : "not set"],
              ["Service token", c.serviceToken ? "set" : "not set"],
            ]}
          />
        </Card>
      </div>
    </>
  );
}
