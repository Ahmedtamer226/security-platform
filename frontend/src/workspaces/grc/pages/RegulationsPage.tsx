import { useState } from "react";
import { FileUp, Library } from "lucide-react";
import { CORE_FRAMEWORKS } from "../../../api/ports/contracts";
import { Card, PageHeader, Pill } from "../../../design-system";
import { Field, FilePick, GrcBanner, inputClass, PortCard, PortSubmit, PortTag } from "../shared";
import s from "../grc.module.css";

export default function RegulationsPage() {
  const [file, setFile] = useState<File | null>(null);
  const [fileErr, setFileErr] = useState<string | null>(null);
  const [title, setTitle] = useState("");
  const [jurisdiction, setJurisdiction] = useState("");
  const valid = !!file && title.trim().length >= 3;
  return (
    <>
      <PageHeader title="Regulatory Library" subtitle="Core control baselines, plus any regulation or circular you upload, parsed into obligations with page/article citations." srs={["M08-01", "M08-02"]} />
      <div className={s.stack}>
        <GrcBanner />
        <Card title="Core baselines (M08-01)" icon={<Library />} actions={<PortTag port="grc.regulations" />}>
          <div className={s.grid4}>
            {CORE_FRAMEWORKS.map((f) => (
              <div key={f} className={s.tile}>
                <h4>{f}</h4>
                <span className="dim" style={{ fontSize: 12 }}>Controls indexed: <b>—</b></span>
                <Pill tone="purple">awaiting index</Pill>
              </div>
            ))}
          </div>
          <p className={s.note} style={{ marginTop: 12 }}>The SRS fixes these baselines; their control counts and index dates come from GRC's knowledge base.</p>
        </Card>
        <div className={s.wide}>
          <PortCard port="grc.regulations" title="Obligations" columns={["Framework", "Clause", "Obligation", "Citation (page · article)", "Mapped controls"]} what="Every obligation in the selected framework, each with the page and article it was parsed from." />
          <Card title="Ingest a new regulation (M08-02)" icon={<FileUp />} actions={<PortTag port="grc.regulations.upload" />}>
            <div className={s.stack} style={{ gap: 12 }}>
              <FilePick accept=".pdf" label="Regulatory PDF or circular" maxMb={25} onFile={(f, e) => { setFile(f); setFileErr(e); }} />
              {fileErr && <span className={s.fieldError}>{fileErr}</span>}
              {file && <span className="mono dim" style={{ fontSize: 12 }}>{file.name} · {(file.size / 1024).toFixed(0)} KB (kept in this browser)</span>}
              <Field label="Title" hint="e.g. CBE cybersecurity circular 2026" error={title && title.trim().length < 3 ? "At least 3 characters" : null}>
                <input className={inputClass(!!title && title.trim().length < 3)} value={title} onChange={(e) => setTitle(e.target.value)} />
              </Field>
              <Field label="Jurisdiction / issuer" hint="optional">
                <input className={inputClass()} value={jurisdiction} onChange={(e) => setJurisdiction(e.target.value)} />
              </Field>
            </div>
            <PortSubmit port="grc.regulations.upload" label="Parse and index" valid={valid} />
            <p className={s.note} style={{ marginTop: 10 }}>GRC parses clauses into structured obligations with citations and indexes them into the RAG store at once.</p>
          </Card>
        </div>
      </div>
    </>
  );
}
