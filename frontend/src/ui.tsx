import { createContext, useCallback, useContext, useEffect, useRef, useState, type ButtonHTMLAttributes, type FormEvent, type ReactNode } from "react";
import { AnimatePresence, motion } from "motion/react";
import { CircleAlert, CircleCheck, LoaderCircle, X } from "lucide-react";
import { errorText, levels, type Counts, type ImageSummary, type Job } from "./api";

export function SeverityBar({ counts, height = 6 }: { counts: Counts; height?: number }) {
  const total = levels.reduce((sum, level) => sum + counts[level], 0);
  if (!total) return <div className="severity-bar none" style={{ height }} />;
  return <div className="severity-bar" style={{ height }} role="img" aria-label={levels.map(level => `${counts[level]} ${level.toLowerCase()}`).join(", ")}>
    {levels.filter(level => counts[level]).map(level => <span key={level} className={`bg-${level.toLowerCase()}`} style={{ flexGrow: counts[level] }} />)}
  </div>;
}

export function ErrorMessage({ text }: { text?: string }) {
  return <AnimatePresence initial={false}>{text && <motion.p key="error" role="alert" className="notice error" initial={{ opacity: 0, height: 0 }} animate={{ opacity: 1, height: "auto" }} exit={{ opacity: 0, height: 0 }}>{text}</motion.p>}</AnimatePresence>;
}

export function Empty({ icon, title, text, action }: { icon: ReactNode; title: string; text: ReactNode; action?: ReactNode }) {
  return <div className="empty"><div className="empty-icon">{icon}</div><h3>{title}</h3><p>{text}</p>{action}</div>;
}

export function Modal({ title, children, close }: { title: string; children: ReactNode; close: () => void }) {
  const dialog = useRef<HTMLDialogElement>(null);
  useEffect(() => {
    dialog.current?.showModal();
    // showModal() focuses the first focusable element (the close button); start on the first field instead.
    dialog.current?.querySelector<HTMLElement>("input:not([type=hidden]), textarea")?.focus();
  }, []);
  return <dialog className="dialog" ref={dialog} aria-label={title} onCancel={event => { event.preventDefault(); close(); }} onMouseDown={event => { if (event.currentTarget === event.target) close(); }}>
    <motion.section className="modal" initial={{ opacity: 0, y: 10, scale: .98 }} animate={{ opacity: 1, y: 0, scale: 1 }} transition={{ duration: .18, ease: "easeOut" }}>
      <div className="split"><h2>{title}</h2><button type="button" className="icon-button" aria-label="Close" onClick={close}><X size={17} /></button></div>{children}
    </motion.section>
  </dialog>;
}

export function Spinner({ size = 15 }: { size?: number }) {
  return <LoaderCircle className="spin" size={size} aria-hidden />;
}

/** A button that shows a spinner in place of its icon while work is in progress. */
export function Button({ busy, icon, children, ...props }: ButtonHTMLAttributes<HTMLButtonElement> & { busy?: boolean; icon?: ReactNode }) {
  return <button {...props} disabled={props.disabled || busy} aria-busy={busy || undefined}>{busy ? <Spinner /> : icon}{children}</button>;
}

export function useSubmit() {
  const [working, setWorking] = useState(false);
  const [error, setError] = useState("");
  const submit = useCallback(async (task: () => Promise<void>) => {
    setWorking(true);
    setError("");
    try { await task(); return true; }
    catch (error) { setError(errorText(error)); return false; }
    finally { setWorking(false); }
  }, []);
  return { working, error, submit, clear: () => setError("") };
}

export function formData(event: FormEvent<HTMLFormElement>) {
  event.preventDefault();
  return Object.fromEntries(new FormData(event.currentTarget)) as Record<string, string>;
}

export const actionLabels: Record<string, string> = {
  import: "Import", fix: "Fix", rebuild: "Rebuild with Gemini", suggest: "Find safer versions", switch: "Switch version", scan: "Scan", patch: "Patch", build: "Build", validate: "Test", publish: "Publish",
};

export function status(image: Pick<ImageSummary, "job" | "current_id" | "published" | "blockers"> & { blocking?: string[]; scanned: boolean; step?: string | null }): [string, string] {
  const job = image.job;
  const action = actionLabels[job?.action ?? ""] ?? job?.action;
  if (job?.state === "queued") return ["Waiting to start", "running"];
  if (job?.state === "running") return [job.action === "fix" || job.action === "rebuild" || job.action === "suggest" ? (image.step ? `${image.step}…` : job.action === "suggest" ? "Looking for safer versions…" : job.action === "fix" ? "Fixing…" : "Rebuilding…") : job.action === "import" ? "Importing…" : `${action}…`, "running"];
  if (!image.current_id) return [job?.state === "cancelled" ? "Import cancelled" : "Import failed", "failed"];
  if (job?.state === "failed") return [`${action} failed`, "failed"];
  if (image.published) return ["Published", "success"];
  if (!image.scanned) return ["Not fixed yet", ""];
  if (image.blockers.length === 0) return ["Ready to publish", "success"];
  const blocking = image.blocking ?? [];
  if (blocking.includes("validation_failed")) return ["Test failed", "failed"];
  if (blocking.includes("findings")) return ["Vulnerabilities remain", "warning"];
  if (blocking.includes("validation")) return ["Needs a test", "warning"];
  return ["Blocked", "warning"];
}

export function Status({ label, tone }: { label: string; tone: string }) {
  return <span className={`status ${tone}`}>{tone === "running" ? <Spinner size={11} /> : <i />}{label}</span>;
}

export function SeverityChips({ counts, empty = "Not scanned" }: { counts?: Counts | null; empty?: string }) {
  if (!counts) return <span className="muted">{empty}</span>;
  const shown = levels.filter(level => counts[level] > 0);
  if (!shown.length) return <span className="chip clean">No findings</span>;
  return <span className="chips">{shown.map(level => <span key={level} className={`chip ${level.toLowerCase()}`} title={`${counts[level]} ${level.toLowerCase()}`}>{level[0]}<b>{counts[level]}</b></span>)}</span>;
}

const units: [Intl.RelativeTimeFormatUnit, number][] = [["year", 31536000], ["month", 2592000], ["week", 604800], ["day", 86400], ["hour", 3600], ["minute", 60]];
const relative = new Intl.RelativeTimeFormat(undefined, { numeric: "auto" });

export function Ago({ date }: { date: string }) {
  const [, rerender] = useState(0);
  useEffect(() => { const timer = window.setInterval(() => rerender(value => value + 1), 30000); return () => window.clearInterval(timer); }, []);
  const seconds = (new Date(date).getTime() - Date.now()) / 1000;
  const match = units.find(([, size]) => Math.abs(seconds) >= size);
  const text = match ? relative.format(Math.round(seconds / match[1]), match[0]) : "just now";
  return <time dateTime={date} title={new Date(date).toLocaleString()}>{text}</time>;
}

export function duration(job: Job, now = Date.now()) {
  const end = job.finished ? new Date(job.finished).getTime() : now;
  const seconds = Math.max(0, Math.round((end - new Date(job.started).getTime()) / 1000));
  return seconds < 60 ? `${seconds}s` : `${Math.floor(seconds / 60)}m ${String(seconds % 60).padStart(2, "0")}s`;
}


// ---------------------------------------------------------------- toasts

type Toast = { id: number; text: string; tone: "success" | "error" };
const ToastContext = createContext<(text: string, tone?: Toast["tone"]) => void>(() => {});
export const useToast = () => useContext(ToastContext);

export function ToastProvider({ children }: { children: ReactNode }) {
  const [toasts, setToasts] = useState<Toast[]>([]);
  const counter = useRef(0);
  const push = useCallback((text: string, tone: Toast["tone"] = "success") => {
    const id = ++counter.current;
    setToasts(items => [...items.slice(-3), { id, text, tone }]);
    window.setTimeout(() => setToasts(items => items.filter(item => item.id !== id)), tone === "error" ? 6000 : 3200);
  }, []);
  return <ToastContext.Provider value={push}>
    {children}
    <div className="toasts" role="status" aria-live="polite">
      <AnimatePresence initial={false}>{toasts.map(toast => <motion.div layout key={toast.id} className={`toast ${toast.tone}`} initial={{ opacity: 0, y: 12, scale: .97 }} animate={{ opacity: 1, y: 0, scale: 1 }} exit={{ opacity: 0, scale: .97, transition: { duration: .15 } }}>
        {toast.tone === "error" ? <CircleAlert size={16} /> : <CircleCheck size={16} />}<span>{toast.text}</span>
      </motion.div>)}</AnimatePresence>
    </div>
  </ToastContext.Provider>;
}

export function Skeleton({ rows = 3, columns = 5 }: { rows?: number; columns?: number }) {
  return <tbody aria-hidden>{Array.from({ length: rows }, (_, row) => <tr key={row} className="skeleton-row">{Array.from({ length: columns }, (_, column) => <td key={column}><span className="skeleton" style={{ width: `${45 + ((row * 7 + column * 13) % 40)}%` }} /></td>)}</tr>)}</tbody>;
}
