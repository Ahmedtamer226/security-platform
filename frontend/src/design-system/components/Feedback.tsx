import { createContext, useCallback, useContext, useState, type ReactNode } from "react";
import s from "./ds.module.css";
import { Button } from "./Button";

type ToastKind = "ok" | "error" | "info";
type ToastItem = { id: number; kind: ToastKind; text: string };
type ConfirmReq = { title: string; body: ReactNode; confirm: string; danger?: boolean; resolve: (ok: boolean) => void };

type Ctx = {
  toast: (text: string, kind?: ToastKind) => void;
  confirm: (opts: Omit<ConfirmReq, "resolve">) => Promise<boolean>;
};
const FeedbackCtx = createContext<Ctx | null>(null);

/** Toasts + a promise-based confirm dialog for every outward action (start run, ingest, approve…). */
export function FeedbackProvider({ children }: { children: ReactNode }) {
  const [toasts, setToasts] = useState<ToastItem[]>([]);
  const [pending, setPending] = useState<ConfirmReq | null>(null);

  const toast = useCallback((text: string, kind: ToastKind = "info") => {
    const id = Date.now() + Math.random();
    setToasts((t) => [...t, { id, kind, text }]);
    setTimeout(() => setToasts((t) => t.filter((x) => x.id !== id)), 4800);
  }, []);
  const confirm = useCallback(
    (opts: Omit<ConfirmReq, "resolve">) => new Promise<boolean>((resolve) => setPending({ ...opts, resolve })),
    [],
  );
  const close = (ok: boolean) => {
    pending?.resolve(ok);
    setPending(null);
  };

  return (
    <FeedbackCtx.Provider value={{ toast, confirm }}>
      {children}
      <div className={s.toasts} aria-live="polite">
        {toasts.map((t) => (
          <div key={t.id} className={`${s.toast} ${s[`toast-${t.kind}`]}`}>
            {t.text}
          </div>
        ))}
      </div>
      {pending && (
        <div className={s.overlay} onClick={() => close(false)}>
          <div className={s.dialog} role="dialog" aria-modal="true" aria-labelledby="dlg-title" onClick={(e) => e.stopPropagation()}>
            <h2 id="dlg-title">{pending.title}</h2>
            <p>{pending.body}</p>
            <div className={s.dialogActions}>
              <Button onClick={() => close(false)}>Cancel</Button>
              <Button variant={pending.danger ? "danger" : "primary"} onClick={() => close(true)} autoFocus>
                {pending.confirm}
              </Button>
            </div>
          </div>
        </div>
      )}
    </FeedbackCtx.Provider>
  );
}

export function useFeedback(): Ctx {
  const c = useContext(FeedbackCtx);
  if (!c) throw new Error("useFeedback outside FeedbackProvider");
  return c;
}
