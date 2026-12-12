import { useCallback, useEffect, useRef, useState } from "react";

export const levels = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"] as const;
export type Level = typeof levels[number];
export type Counts = Record<Level, number>;
export type Finding = { cve: string; package: string; severity: Level; title?: string; installed: string; fixed: string; target: string; type: string; class: string; path?: string };
export type ScanMeta = { id: string; image_id: string; at: string; total: number; counts: Counts; fixable: Counts; os?: { family?: string; name?: string } | null };
export type Scan = ScanMeta & { findings: Finding[] };
export type JobState = "queued" | "running" | "succeeded" | "failed" | "cancelled";
export type Job = { id: string; action: string; state: JobState; started: string; finished: string | null };
export type Validation = { state: "passed" | "failed"; command: string; at: string; auto?: boolean };
export type VersionKind = "import" | "upgrade" | "switch" | "patch" | "harden" | "build" | "ai";
export type Version = {
  id: string; number: number; image_id: string; ref: string; kind: VersionKind; at: string; source?: string | null;
  dockerfile: string | null; parent: string | null; scan: ScanMeta | null; validation: Validation | null;
};
export type BlockKind = "scan" | "findings" | "validation" | "validation_failed";
export type Step = { key: string; label: string; state: "pending" | "running" | "done" | "skipped" | "failed" | "cancelled"; detail: string };
export type FixResult = {
  before: Counts; after: Counts; before_total: number; after_total: number; start_version: number; final_version: number;
  notes: string[]; remaining: { os_fixable: number; app_fixable: number; unfixable: number };
  ai_summary: string | null; ready: boolean; blocking: BlockKind[]; job?: string; at?: string;
};
export type OSInfo = { family?: string; name?: string } | null;
export type Alternative = {
  tag: string; source: string; family: string; os: OSInfo; counts: Counts; total: number; fixable: number;
  score: number; meets_policy: boolean; size: number | null;
};
export type Alternatives = {
  at: string; job: string; line: string; registry: string; recommended: string | null; options: Alternative[];
  current: { tag: string; version: number; counts: Counts; total: number; score: number; os: OSInfo; size: number | null };
};
export type Publication = { destination: string; at: string; image_id: string; version?: number; registry?: string };
export type ImageSummary = {
  id: string; name: string; tag: string; registry: string; source: string; created: string; updated: string;
  current_id: string | null; blockers: string[]; hint: string | null; blocking: BlockKind[]; job: Job | null; step: string | null;
  scan: Omit<ScanMeta, "id" | "image_id"> | null; version: number | null; versions: number;
  validation: Validation["state"] | null; published: boolean;
};
export type Image = {
  id: string; name: string; tag: string; registry: string; source: string; created: string; updated: string;
  original_id: string | null; current_id: string | null; current_version: string | null;
  baseline: Scan | null; scan: Scan | null; validation: Validation | null; dockerfile: string;
  versions: Version[]; publications: Publication[]; job: Job | null; history: Job[];
  blockers: string[]; hint: string | null; blocking: BlockKind[]; fix: FixResult | null;
  validation_command: string | null; ai: boolean; alternatives: Alternatives | null; base_tag: string; fixable_now: number;
};
export type Registry = { id: string; name: string; kind: string; host: string; username: string };
export type LogWindow = Job & { lines: string[]; next: number; skipped: number; steps: Step[]; result: FixResult | null };
export type AISettings = { connected: boolean; model: string; from_env: boolean; key_hint: string | null; ready: boolean };

export const isActive = (job: Job | null | undefined) => job?.state === "queued" || job?.state === "running";

export async function api<T>(path: string, method = "GET", body?: unknown, signal?: AbortSignal): Promise<T> {
  let response: Response;
  try {
    response = await fetch("/api" + path, {
      method, signal, headers: body === undefined ? undefined : { "Content-Type": "application/json" },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
  } catch (error) {
    if (error instanceof DOMException && error.name === "AbortError") throw error;
    throw new Error("Cannot reach the CIF server. Check that it is running.");
  }
  const text = await response.text();
  let data: unknown = text;
  try { data = text ? JSON.parse(text) : null; } catch { /* keep the plain-text body */ }
  if (!response.ok) {
    const detail = data && typeof data === "object" && "detail" in data ? (data as { detail: unknown }).detail : data;
    const message = Array.isArray(detail)
      ? detail.map(item => `${item.loc?.at(-1) ?? "field"} · ${item.msg}`).join(" / ")
      : typeof detail === "string" && detail.trim() ? detail.trim() : `Request failed (${response.status})`;
    throw new Error(message);
  }
  return data as T;
}

export const errorText = (error: unknown) => error instanceof Error ? error.message : String(error);

/**
 * Loads a resource and optionally refreshes it. `interval` may change between renders:
 * pass a short interval while work is in progress and null when the data is settled.
 * Refreshes pause in background tabs and resume immediately when the tab becomes visible.
 */
export function useResource<T>(path: string, interval: number | null = null) {
  const [record, setRecord] = useState<{ path: string; data?: T; error?: string }>();
  const [version, setVersion] = useState(0);
  const reload = useCallback(() => setVersion(value => value + 1), []);
  useEffect(() => {
    let active = true;
    let timer: number | undefined;
    let loading = false;
    const controller = new AbortController();
    async function load() {
      if (loading) return;
      loading = true;
      window.clearTimeout(timer);
      try {
        const data = await api<T>(path, "GET", undefined, controller.signal);
        if (active) setRecord({ path, data });
      } catch (error) {
        if (active && !controller.signal.aborted) setRecord(previous => ({ path, data: previous?.path === path ? previous.data : undefined, error: errorText(error) }));
      } finally {
        loading = false;
        if (active && interval) timer = window.setTimeout(load, document.hidden ? Math.max(interval, 15000) : interval);
      }
    }
    const visible = () => { if (!document.hidden) void load(); };
    void load();
    document.addEventListener("visibilitychange", visible);
    return () => { active = false; controller.abort(); window.clearTimeout(timer); document.removeEventListener("visibilitychange", visible); };
  }, [path, interval, version]);
  const setData = useCallback((data: T) => setRecord({ path, data }), [path]);
  return {
    data: record?.path === path ? record.data : undefined,
    error: record?.path === path ? record.error : undefined,
    setData, reload,
  };
}

/** Follows a job's log incrementally; calls onSettled once when a live job reaches a final state. */
export function useJobLog(job: Job | null | undefined, onSettled: (state: JobState) => void = () => {}) {
  const [log, setLog] = useState<{ id: string; lines: string[]; state: Job["state"]; skipped: number; steps: Step[]; result: FixResult | null }>();
  const settled = useRef(onSettled);
  settled.current = onSettled;
  const id = job?.id;
  const live = isActive(job);
  useEffect(() => {
    if (!id) return;
    let active = true;
    let timer: number | undefined;
    let next = 0;
    let wasLive = live;
    const controller = new AbortController();
    setLog(previous => previous?.id === id ? previous : { id, lines: [], state: job!.state, skipped: 0, steps: [], result: null });
    async function poll() {
      try {
        const window_ = await api<LogWindow>(`/jobs/${id}/logs?since=${next}`, "GET", undefined, controller.signal);
        if (!active) return;
        const fresh = window_.lines;
        const skipped = window_.skipped;
        next = window_.next;
        setLog(previous => {
          const base = previous && previous.id === id && next - fresh.length > 0 ? previous.lines : [];
          const lines = fresh.length || skipped ? [...base, ...fresh].slice(-4000) : base;
          return { id: id!, lines, state: window_.state, skipped: (previous && previous.id === id ? previous.skipped : 0) + skipped, steps: window_.steps ?? [], result: window_.result ?? null };
        });
        if (isActive(window_)) {
          wasLive = true;
          timer = window.setTimeout(poll, document.hidden ? 5000 : 600);
        } else if (wasLive) {
          settled.current(window_.state);
        }
      } catch {
        if (active && !controller.signal.aborted) timer = window.setTimeout(poll, 2000);
      }
    }
    void poll();
    return () => { active = false; controller.abort(); window.clearTimeout(timer); };
    // Restart only when the job or its liveness changes.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [id, live]);
  return log?.id === id ? log : undefined;
}

export function useNow(enabled: boolean, every = 1000) {
  const [now, setNow] = useState(Date.now());
  useEffect(() => {
    if (!enabled) return;
    const timer = window.setInterval(() => setNow(Date.now()), every);
    return () => window.clearInterval(timer);
  }, [enabled, every]);
  return now;
}
