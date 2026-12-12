import { memo, useEffect, useLayoutEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { Link, NavLink, useNavigate, useParams, useSearchParams } from "react-router";
import { AnimatePresence, motion } from "motion/react";
import {
  ArrowDownToLine, ArrowLeft, ArrowRight, Check, ChevronRight, CircleCheck, CircleDot, CloudUpload, Compass, ExternalLink, FileCode,
  History, Layers, LayoutGrid, Minus, OctagonX, RotateCcw, ScanLine, Search, ShieldAlert, ShieldCheck, Sparkles, Terminal, Trash2, Wand2, X, Copy, Download,
} from "lucide-react";
import {
  api, isActive, levels, useJobLog, useNow, useResource,
  type Alternative, type Finding, type FixResult, type Image, type Job, type JobState, type Registry, type Scan, type Step, type Version,
} from "./api";
import { actionLabels, Ago, Button, duration, Empty, ErrorMessage, formData, Modal, SeverityBar, SeverityChips, Spinner, Status, status, useSubmit, useToast } from "./ui";

type Act = (action: string, payload?: object) => Promise<boolean>;
type Section = "overview" | "vulnerabilities" | "safer" | "versions" | "activity" | "build" | "test";
const SECTIONS: Section[] = ["overview", "vulnerabilities", "safer", "versions", "activity", "build", "test"];

export function DetailRoute() {
  const { id, section } = useParams();
  return <Detail key={id} id={id!} section={SECTIONS.includes(section as Section) ? section as Section : "overview"} />;
}

const short = (id: string | null) => id ? id.replace("sha256:", "").slice(0, 12) : "";
const kindLabel: Record<Version["kind"], string> = { import: "Imported", upgrade: "Newer base tag", switch: "Switched version", patch: "Patched", harden: "Hardened", build: "Custom build", ai: "Gemini rebuild" };
const plainSource = (source?: string | null) => source ? source.split("/").slice(1).join("/").replace("library/", "") : "";

function Detail({ id, section }: { id: string; section: Section }) {
  const path = `/images/${id}`;
  const { data: image, error, setData, reload } = useResource<Image>(path);
  const toast = useToast();
  const navigate = useNavigate();
  const operation = useSubmit();
  const [search, setSearch] = useSearchParams();
  const [publishing, setPublishing] = useState(search.get("publish") === "1");
  const [removing, setRemoving] = useState(false);
  const [viewing, setViewing] = useState<Job>();
  const go = (target: Section) => navigate(target === "overview" ? path : `${path}/${target}`);

  useEffect(() => { if (search.get("publish")) setSearch({}, { replace: true }); }, [search, setSearch]);

  const latest = image?.job;
  const live = useJobLog(latest, (state: JobState) => {
    reload();
    const label = actionLabels[latest?.action ?? ""] ?? "Operation";
    if (state === "succeeded") toast(latest?.action === "fix" ? "Fix finished" : latest?.action === "rebuild" ? "Gemini rebuild finished" : latest?.action === "suggest" ? "Safer versions checked" : latest?.action === "switch" ? "Switched version" : `${label} finished`);
    else if (state === "failed") toast(`${label} failed`, "error");
    else if (state === "cancelled") toast(`${label} cancelled`, "error");
  });
  const history = useJobLog(viewing && viewing.id !== latest?.id ? viewing : undefined);

  const act: Act = (action, payload) => operation.submit(async () => {
    const result = await api<{ job: Job }>(`${path}/actions`, "POST", { ...payload, action });
    setViewing(undefined);
    if (image) setData({ ...image, job: result.job, history: [result.job, ...image.history] });
    if (section !== "overview" && !["validate", "scan"].includes(action)) go("overview");  // progress lives on Overview
  });
  const openLog = (job?: Job) => { setViewing(job); go("activity"); };

  if (!image) return <div className="image-page"><aside className="image-nav"><Link className="back" to="/images"><ArrowLeft size={15} /> Images</Link></aside>
    <div className="image-content"><ErrorMessage text={error} />{!error && <DetailSkeleton />}</div></div>;

  const jobState = live?.state ?? image.job?.state;
  const running = isActive(image.job) && (jobState === "queued" || jobState === "running");
  const busy = running || operation.working;
  const current = image.versions.find(item => item.id === image.current_version);
  const published = image.publications.find(item => item.image_id === image.current_id);
  const runningStep = live?.steps.find(step => step.state === "running")?.label;
  let origin: Version | undefined = current;
  while (origin && !origin.source) origin = image.versions.find(item => item.id === origin!.parent);
  const basedOn = origin?.source && origin.source !== image.source ? plainSource(origin.source) : null;
  const [label, tone] = status({ ...image, job: image.job && { ...image.job, state: jobState! }, published: Boolean(published), scanned: Boolean(image.scan), step: runningStep });
  const shownJob = viewing && viewing.id !== latest?.id ? viewing : image.job;
  const shownLog = viewing && viewing.id !== latest?.id ? history : live;
  const imported = Boolean(image.current_id);
  const better = image.alternatives?.options.filter(option => option.score < image.alternatives!.current.score).length ?? 0;

  const nav: { key: Section; label: string; icon: ReactNode; meta?: ReactNode; hidden?: boolean }[] = [
    { key: "overview", label: "Overview", icon: <LayoutGrid size={15} /> },
    { key: "vulnerabilities", label: "Vulnerabilities", icon: <ShieldAlert size={15} />, meta: image.scan ? image.scan.total : undefined, hidden: !imported },
    { key: "safer", label: "Safer versions", icon: <Compass size={15} />, meta: better ? <span className="nav-dot success" title={`${better} cleaner`} /> : undefined, hidden: !imported },
    { key: "versions", label: "Versions", icon: <Layers size={15} />, meta: image.versions.length || undefined, hidden: !imported },
    { key: "activity", label: "Activity", icon: <History size={15} />, meta: running ? <Spinner size={12} /> : image.job?.state === "failed" ? <span className="nav-dot failed" /> : undefined },
    { key: "build", label: "Custom build", icon: <FileCode size={15} />, hidden: !imported },
    { key: "test", label: "Test command", icon: <ShieldCheck size={15} />, meta: image.validation ? <span className={`nav-dot ${image.validation.state === "passed" ? "success" : "failed"}`} /> : undefined, hidden: !imported },
  ];
  const sectionTitle = nav.find(item => item.key === section)!.label;

  return <div className="image-page">
    <aside className="image-nav">
      <Link className="back" to="/images"><ArrowLeft size={15} /> Images</Link>
      <div className="image-identity">
        <h1>{image.name}<span className="tag-text">:{image.tag}</span></h1>
        {basedOn && <small>now <code>{basedOn}</code></small>}
        <Status label={label} tone={tone} />
      </div>
      {<nav aria-label="Image sections">{nav.filter(item => !item.hidden).map(item =>
        <NavLink key={item.key} to={item.key === "overview" ? path : `${path}/${item.key}`} end className={({ isActive: active }) => active ? "active" : undefined}>
          {item.icon}<span>{item.label}</span>{item.meta !== undefined && <span className="nav-meta">{item.meta}</span>}
        </NavLink>)}
      </nav>}
      <button className="ghost danger-text remove-image" disabled={running} title={running ? "Cancel the running operation first" : undefined} onClick={() => setRemoving(true)}><Trash2 size={14} /> Remove image</button>
    </aside>

    <div className="image-content">
      {section !== "overview" && <h2 className="section-title">{sectionTitle}</h2>}
      <ErrorMessage text={error || operation.error} />
      <motion.div key={section} initial={{ opacity: 0, y: 4 }} animate={{ opacity: 1, y: 0 }} transition={{ duration: .15 }}>
        {(section === "overview" || !imported) && <>
          <Hero image={image} running={running} busy={busy} jobState={jobState} steps={live?.steps ?? []}
            published={published?.destination} act={act} working={operation.working}
            onPublish={() => setPublishing(true)} onShowLog={() => openLog()}
            onCancel={() => void operation.submit(async () => { await api(`${path}/cancel`, "POST"); })} />
          {imported && <Glance image={image} current={current} basedOn={basedOn} published={published?.destination} jobState={jobState} go={go} />}
        </>}
        {imported && section === "vulnerabilities" && <section className="panel">
          <div className="panel-head split">{image.scan ? <SeverityChips counts={image.scan.counts} /> : <span />}
            <div className="inline">{image.scan && <small>Scanned <Ago date={image.scan.at} /></small>}<Button disabled={busy} icon={<ScanLine size={15} />} onClick={() => void act("scan")}>Rescan</Button></div></div>
          <Findings scan={image.scan} name={`${image.name}-${image.tag}`} />
        </section>}
        {imported && section === "safer" && (image.alternatives ? <SaferVersions image={image} act={act} busy={busy} working={operation.working} />
          : <section className="panel"><Empty icon={<Compass size={24} />} title="Not checked yet" text="CIF scans the slim, alpine and full variants of this release in the registry and ranks them. Nothing changes until you switch."
            action={<Button className="primary" busy={operation.working} disabled={busy} icon={<Compass size={15} />} onClick={() => void act("suggest")}>Find safer versions</Button>} /></section>)}
        {imported && section === "versions" && <VersionsTab image={image} busy={busy} onChange={reload} />}
        {section === "activity" && <div className="activity-layout">
          <ActivityTab image={image} viewing={shownJob?.id} view={job => setViewing(job)} />
          {shownJob && <LogPanel job={{ ...shownJob, state: shownLog?.state ?? shownJob.state }} lines={shownLog?.lines} skipped={shownLog?.skipped ?? 0} isHistory={shownJob.id !== latest?.id} />}
        </div>}
        {imported && section === "build" && <CustomBuild image={image} busy={busy} act={act} />}
        {imported && section === "test" && <TestCommand image={image} busy={busy} act={act} />}
      </motion.div>
    </div>

    {publishing && <PublishModal image={image} close={() => setPublishing(false)} act={act} />}
    {removing && <Modal title={`Remove ${image.name}:${image.tag}?`} close={() => setRemoving(false)}>
      <p>Its local versions are deleted. Published copies are not affected.</p>
      <ErrorMessage text={operation.error} />
      <div className="form-actions"><button onClick={() => setRemoving(false)}>Cancel</button><Button className="danger" busy={operation.working} icon={<Trash2 size={15} />} onClick={() => void operation.submit(async () => {
        await api(path, "DELETE");
        toast(`Removed ${image.name}:${image.tag}`);
        navigate("/images");
      })}>Remove</Button></div>
    </Modal>}
  </div>;
}

function Glance({ image, current, basedOn, published, jobState, go }: { image: Image; current?: Version; basedOn: string | null; published?: string; jobState?: JobState; go: (section: Section) => void }) {
  const os = image.scan?.os;
  const validation = image.validation;
  const lastJob = image.job ? { ...image.job, state: jobState ?? image.job.state } : image.history[0];
  const rows: [string, ReactNode, Section?][] = [
    ["Version", current ? <>v{current.number} · {kindLabel[current.kind]}</> : "—", "versions"],
    ["Base image", <code>{basedOn ?? plainSource(image.source)}</code>],
    ["Operating system", os?.family ? `${os.family[0].toUpperCase()}${os.family.slice(1)} ${os.name ?? ""}` : "—"],
    ["Last scan", image.scan ? <Ago date={image.scan.at} /> : "Not scanned", "vulnerabilities"],
    ["Check", validation ? <span className={validation.state === "passed" ? "success" : "failed"}>{validation.state === "passed" ? "Passed" : "Failed"}{validation.auto ? " · entrypoint" : " · test command"}</span> : "Not run", "test"],
    ["Published", published ? <code>{published}</code> : "Not yet"],
    ["Last activity", lastJob ? <>{actionLabels[lastJob.action] ?? lastJob.action} {lastJob.state} <Ago date={lastJob.started} /></> : "—", "activity"],
  ];
  return <section className="glance" aria-label="At a glance">
    {rows.map(([label, value, target]) => <div key={label} className="glance-row">
      <span>{label}</span>
      {target ? <button className="glance-value link" onClick={() => go(target)}>{value}<ChevronRight size={13} /></button> : <span className="glance-value">{value}</span>}
    </div>)}
  </section>;
}

function DetailSkeleton() {
  return <div aria-label="Loading image" className="detail-skeleton">
    <span className="skeleton block" /><span className="skeleton" style={{ width: "60%" }} /><span className="skeleton" style={{ width: "40%" }} />
  </div>;
}

// ---------------------------------------------------------------- hero

function Hero({ image, running, busy, jobState, steps, published, act, working, onPublish, onShowLog, onCancel }: {
  image: Image; running: boolean; busy: boolean; jobState?: JobState; steps: Step[]; published?: string;
  act: Act; working: boolean; onPublish: () => void; onShowLog: () => void; onCancel: () => void;
}) {
  const job = image.job;
  const now = useNow(running);
  const [cancelling, setCancelling] = useState(false);
  useEffect(() => { if (!running) setCancelling(false); }, [running]);
  const detailsButton = <button className="ghost" onClick={onShowLog}><Terminal size={14} /> Log</button>;
  const cancelButton = <Button className="danger" busy={cancelling} icon={<X size={14} />} onClick={() => { setCancelling(true); onCancel(); }}>Cancel</Button>;

  if (!image.current_id) {
    return <section className="hero">
      <div className="hero-main">
        <div className="hero-icon">{running ? <Spinner size={22} /> : <ArrowDownToLine size={22} />}</div>
        <div className="hero-text"><h2>{running ? "Importing image…" : "Import did not complete"}</h2><p>{running ? `Docker is pulling ${image.source}.` : "Check the details, then try again."}</p></div>
        <div className="hero-actions">{detailsButton}{!running && <Button className="primary" busy={working} icon={<RotateCcw size={15} />} onClick={() => void act("import")}>Try again</Button>}</div>
      </div>
    </section>;
  }

  if (running && job) {
    const rebuilding = job.action === "rebuild", fixing = job.action === "fix" || rebuilding, suggesting = job.action === "suggest";
    const title = rebuilding ? "Rebuilding with Gemini" : fixing ? "Fixing vulnerabilities" : suggesting ? "Looking for safer versions" : job.action === "switch" ? "Switching version…" : `${actionLabels[job.action] ?? job.action} in progress…`;
    const note = rebuilding ? " · Gemini writes a Dockerfile for what is left; CIF builds, rescans and checks it, and keeps it only if it helps"
      : fixing ? " · every change is rescanned and checked, and kept only if it helps"
      : suggesting ? " · other versions are scanned in the registry; nothing changes until you pick one"
      : job.action === "switch" ? " · pulling, scanning and checking the new version" : "";
    return <section className="hero live">
      <div className="progress" aria-hidden />
      <div className="hero-main">
        <div className="hero-icon">{fixing ? <Sparkles size={22} /> : suggesting ? <Compass size={22} /> : <Spinner size={22} />}</div>
        <div className="hero-text">
          <h2>{jobState === "queued" ? "Waiting to start…" : title}</h2>
          <p>{duration(job, now)}{note}</p>
        </div>
        <div className="hero-actions">{detailsButton}{cancelButton}</div>
      </div>
      {(fixing || suggesting) && <Steps steps={steps} />}
    </section>;
  }

  const scan = image.scan;
  const currentNumber = image.versions.find(item => item.id === image.current_version)?.number;
  const fix = image.fix && image.fix.final_version === currentNumber ? image.fix : null;
  const ready = image.blockers.length === 0;
  const failed = job?.state === "failed";
  const fixableLeft = scan ? image.fixable_now ?? 0 : 0;
  const appFixable = scan ? scan.findings.filter(row => row.fixed).length - fixableLeft : 0;
  const kinds = image.blocking ?? [];

  let headline: ReactNode, message: ReactNode, primary: ReactNode = null, secondary: ReactNode = null;
  const alternatives = image.alternatives;
  const checked = Boolean(alternatives && ((alternatives.current.tag === image.base_tag && alternatives.current.version === currentNumber) || alternatives.recommended === image.base_tag));
  const better = checked && alternatives?.recommended && alternatives.recommended !== image.base_tag ? alternatives.options.find(option => option.tag === alternatives.recommended) : undefined;
  const suggestButton = (big?: boolean) => <Button className={big ? "primary big" : "ghost"} busy={working} disabled={busy} icon={<Compass size={big ? 16 : 14} />} onClick={() => void act("suggest")}>Find safer versions</Button>;
  const plural = (count: number, word: string) => `${count} ${word}${count === 1 ? "" : "s"}`;
  const rebuildButton = (big?: boolean) => <Button className={big ? "primary big" : "ghost"} busy={working} disabled={busy}
    icon={<Wand2 size={big ? 16 : 14} />} onClick={() => void act("rebuild")}>Rebuild with Gemini</Button>;
  if (failed) {
    headline = `${actionLabels[job!.action] ?? "Operation"} failed`;
    message = "See the log for what happened.";
    primary = <FixButton act={act} working={working} disabled={busy} label={job!.action === "fix" ? "Try again" : undefined} />;
  } else if (!scan) {
    headline = "Not fixed yet";
    message = "Scan, patch and check it in one click.";
    primary = <FixButton act={act} working={working} disabled={busy} />;
  } else if (published && ready) {
    headline = "Published";
    message = <code>{published}</code>;
    primary = <button onClick={onPublish}><CloudUpload size={15} /> Publish again</button>;
  } else if (ready) {
    headline = scan.total === 0 ? "Clean" : "Ready to publish";
    message = scan.total === 0 ? "No known vulnerabilities." : "No critical or high vulnerabilities.";
    primary = <button className="primary big" onClick={onPublish}><CloudUpload size={16} /> Publish</button>;
    if (fixableLeft) secondary = <FixButton act={act} working={working} disabled={busy} label="Fix again" quiet />;
    else if (scan.total > 0 && image.ai) secondary = rebuildButton();
  } else if (kinds.includes("findings") && fixableLeft > 0) {
    headline = plural(scan.total, "vulnerability").replace("ys", "ies");
    message = `${fixableLeft} can be fixed.`;
    primary = <FixButton act={act} working={working} disabled={busy} />;
    if (!checked) secondary = suggestButton();
  } else if (kinds.includes("findings")) {
    headline = plural(scan.total, "vulnerability").replace("ys", "ies");
    const appNote = appFixable ? ` ${appFixable} only in a newer app release.` : "";
    if (better) {
      message = `No fix exists for these.${appNote} A safer version is available.`;
      if (image.ai) secondary = rebuildButton();
    } else if (checked) {
      message = image.ai ? `No package fix exists for these, and no other version is cleaner.${appNote} Gemini can write a custom rebuild that removes or replaces what is vulnerable.`
        : `No fix exists for these yet, and no other version is cleaner.${appNote} Connect Google in Integrations to let Gemini write a custom rebuild.`;
      primary = image.ai ? rebuildButton(true) : suggestButton();
    } else {
      message = `No fix exists for these.${appNote} Another variant may be cleaner${image.ai ? ", or Gemini can write a custom rebuild" : ""}.`;
      primary = suggestButton(true);
      if (image.ai) secondary = rebuildButton();
    }
  } else if (kinds.includes("validation_failed")) {
    headline = "Check failed";
    message = "The image failed its test command.";
    primary = <FixButton act={act} working={working} disabled={busy} label="Fix again" />;
  } else {
    headline = "Needs a check";
    message = "Tell CIF how to check the image works.";
  }
  const switchBetter = better && <Button className={primary ? "" : "primary big"} busy={working} disabled={busy} icon={<ShieldCheck size={primary ? 14 : 16} />} onClick={() => void act("switch", { tag: better.tag })}>Switch</Button>;

  return <section className={`hero ${ready ? "ready" : failed ? "failed" : ""}`}>
    <div className="hero-main">
      <div className="hero-numbers">
        {fix && fix.before_total !== fix.after_total
          ? <div className="before-after"><span className="was">{fix.before_total}</span><ArrowRight size={18} /><strong>{fix.after_total}</strong></div>
          : <strong className="big-number">{scan ? scan.total : "—"}</strong>}
        {scan && <SeverityBar counts={scan.counts} />}
      </div>
      <div className="hero-text">
        <h2>{failed ? <OctagonX size={17} className="failed" /> : ready ? <CircleCheck size={17} className="success" /> : null}{headline}</h2>
        <p>{message}</p>
        {!failed && scan && kinds.length === 1 && kinds[0] === "validation" && <InlineTest image={image} act={act} busy={busy} />}
      </div>
      <div className="hero-actions">{failed && detailsButton}{secondary}{primary}</div>
    </div>
    {better && <div className="hero-offer">
      <Compass size={15} />
      <span><code>{image.name}:{better.tag}</code><small>{plural(better.total, "vulnerability").replace("ys", "ies")}{alternatives!.current.total ? ` · −${Math.max(0, Math.round((1 - better.total / alternatives!.current.total) * 100))}%` : ""}{better.os?.family ? ` · ${better.os.family}` : ""}</small></span>
      {switchBetter}
    </div>}
    {fix && !failed && <FixSummary fix={fix} />}
  </section>;
}

const megabytes = (bytes: number | null) => bytes ? `${Math.round(bytes / 1_000_000)} MB` : "—";
const osLabel = (os: Alternative["os"]) => os?.family ? `${os.family[0].toUpperCase()}${os.family.slice(1)} ${os.name ?? ""}`.trim() : "";
const familyLabel: Record<string, string> = { alpine: "Alpine", slim: "Slim", full: "Full", distroless: "Distroless", minimal: "Minimal", chainguard: "Chainguard" };

function SaferVersions({ image, act, busy, working }: { image: Image; act: Act; busy: boolean; working: boolean }) {
  const data = image.alternatives!;
  const current = data.current;
  const stale = current.tag !== image.base_tag || current.version !== image.versions.find(item => item.id === image.current_version)?.number;
  const recommended = data.options.find(option => option.tag === data.recommended);
  const changesOS = recommended && !stale && recommended.os?.family && current.os?.family && recommended.os.family !== current.os.family;
  const change = (option: Alternative) => {
    if (!current.total) return option.total ? <span className="failed">+{option.total}</span> : <span className="muted">same</span>;
    const percent = Math.round((option.total - current.total) / current.total * 100);
    return percent === 0 ? <span className="muted">same</span> : <span className={percent < 0 ? "success" : "failed"}>{percent > 0 ? "+" : "−"}{Math.abs(percent)}%</span>;
  };
  return <section className="panel safer">
    <div className="panel-head split">
      <small>{data.line} on {data.registry === "docker.io" ? "Docker Hub" : data.registry} · checked <Ago date={data.at} />{stale ? " (before your last change)" : ""}</small>
      <Button busy={working} disabled={busy} icon={<RotateCcw size={14} />} onClick={() => void act("suggest")}>Check again</Button>
    </div>
    <div className="safer-rows" role="table" aria-label="Safer versions">
      <div className="safer-row head" role="row"><span role="columnheader">Version</span><span role="columnheader">Vulnerabilities</span><span role="columnheader">Change</span><span role="columnheader">Size</span><span role="columnheader" aria-label="Action" /></div>
      <div className="safer-row now" role="row">
        <span className="safer-tag"><code>{current.tag}</code><small>{osLabel(current.os)} · {stale ? `v${current.version}` : "now"}</small></span>
        <span className="safer-vulns"><strong>{current.total}</strong><SeverityBar counts={current.counts} /></span>
        <span className="muted">—</span><span className="muted">{megabytes(current.size)}</span>{stale ? <span className="muted">v{current.version}</span> : <span className="badge">current</span>}
      </div>
      {data.options.map(option => <div className={`safer-row ${option.tag === data.recommended ? "best" : ""}`} role="row" key={option.tag}>
        <span className="safer-tag"><code>{option.tag}</code><small>{option.os?.family === option.family ? osLabel(option.os) : `${familyLabel[option.family] ?? option.family}${option.os ? ` · ${osLabel(option.os)}` : ""}`}{option.meets_policy && <> · <span className="success">publishable</span></>}</small></span>
        <span className="safer-vulns"><strong>{option.total}</strong><SeverityBar counts={option.counts} /></span>
        <span>{change(option)}</span>
        <span className="muted">{megabytes(option.size)}</span>
        <span>{option.tag === image.base_tag ? <span className="badge">current</span>
          : <Button className={option.tag === data.recommended ? "primary" : ""} disabled={busy} icon={option.tag === data.recommended ? <ShieldCheck size={14} /> : undefined} onClick={() => void act("switch", { tag: option.tag })}>{option.tag === data.recommended ? "Switch (best)" : "Switch"}</Button>}</span>
      </div>)}
    </div>
    {!data.options.length && <p className="loading">No other variants were found for this release line.</p>}
    {data.options.length > 0 && !recommended && <p className="safer-note">None of these has fewer vulnerabilities than what you have now.</p>}
    {changesOS && <p className="safer-note">The best option runs on {osLabel(recommended!.os)} instead of {osLabel(current.os)}. Most apps work unchanged, but programs with compiled add-ons may need a rebuild. CIF runs the image check before switching and keeps your current version if it fails.</p>}
  </section>;
}

function FixButton({ act, working, disabled, label = "Fix vulnerabilities", quiet }: { act: Act; working: boolean; disabled: boolean; label?: string; quiet?: boolean }) {
  return <Button className={quiet ? "" : "primary big"} busy={working} disabled={disabled} icon={<Sparkles size={quiet ? 15 : 16} />} onClick={() => void act("fix")}>{label}</Button>;
}

const stepIcon = (state: Step["state"]) => state === "running" ? <Spinner size={14} /> : state === "done" ? <Check size={14} /> : state === "failed" || state === "cancelled" ? <X size={14} /> : state === "skipped" ? <Minus size={14} /> : <CircleDot size={12} />;

function Steps({ steps }: { steps: Step[] }) {
  if (!steps.length) return <ol className="steps"><li className="running"><span className="step-icon"><Spinner size={14} /></span><span className="step-label">Starting…</span></li></ol>;
  return <ol className="steps">{steps.map(step => <li key={step.key} className={step.state}>
    <span className="step-icon">{stepIcon(step.state)}</span>
    <span className="step-label">{step.label}</span>
    <AnimatePresence mode="wait" initial={false}>{step.detail && <motion.small key={step.detail} initial={{ opacity: 0, x: -4 }} animate={{ opacity: 1, x: 0 }} exit={{ opacity: 0 }}>{step.detail}</motion.small>}</AnimatePresence>
  </li>)}</ol>;
}

function FixSummary({ fix }: { fix: FixResult }) {
  if (!fix.notes.length && !fix.ai_summary) return null;
  return <div className="fix-summary">
    {fix.notes.length > 0 && <ul className="notes">{fix.notes.map(line => <li key={line}><Check size={13} />{line}</li>)}</ul>}
    {fix.ai_summary && <p className="ai-note"><Sparkles size={13} /> {fix.ai_summary}</p>}
  </div>;
}

function InlineTest({ image, act, busy }: { image: Image; act: Act; busy: boolean }) {
  const [command, setCommand] = useState(image.validation_command ?? "");
  return <form className="inline-test" onSubmit={event => { event.preventDefault(); void act("validate", { command }); }}>
    <div className="inline">
      <input className="mono" value={command} onChange={event => setCommand(event.target.value)} required placeholder="e.g. /usr/bin/myapp --version" aria-label="Test command" spellCheck={false} autoCapitalize="none" />
      <Button className="primary" disabled={busy} icon={<ShieldCheck size={15} />}>Run test</Button>
    </div>
    <small>Runs in an isolated container with no network. Exit code 0 passes. CIF uses it after every future fix.</small>
  </form>;
}

// ---------------------------------------------------------------- advanced: findings

const PAGE = 100;

/** One CSV cell: quoted, and neutralised so spreadsheet apps never run it as a formula. */
const csvCell = (value: string | null | undefined) => {
  const text = (value ?? "").replace(/\r?\n/g, " ");
  return `"${(/^[=+\-@\t\r]/.test(text) ? `'${text}` : text).replace(/"/g, '""')}"`;
};
const findingsCsv = (rows: Finding[]) => [
  ["Vulnerability", "Severity", "Package", "Installed", "Fixed version", "Type", "Path", "Target", "Title"].map(csvCell).join(","),
  ...rows.map(row => [row.cve, row.severity, row.package, row.installed, row.fixed, row.type, row.path, row.target, row.title].map(csvCell).join(",")),
].join("\r\n") + "\r\n";

function CopyButton({ text, label = "Copy", disabled }: { text: () => string; label?: string; disabled?: boolean }) {
  const [state, setState] = useState<"idle" | "copied" | "failed">("idle");
  useEffect(() => { if (state === "idle") return; const timer = setTimeout(() => setState("idle"), 1800); return () => clearTimeout(timer); }, [state]);
  return <button type="button" className="ghost" disabled={disabled} aria-live="polite" onClick={() => navigator.clipboard.writeText(text()).then(() => setState("copied"), () => setState("failed"))}>
    {state === "copied" ? <Check size={14} /> : <Copy size={14} />}{state === "copied" ? "Copied" : state === "failed" ? "Copy failed" : label}
  </button>;
}

const Findings = memo(function Findings({ scan, name }: { scan: Scan | null; name: string }) {
  const [fix, setFix] = useState("all");
  const [severity, setSeverity] = useState("all");
  const [query, setQuery] = useState("");
  const [limit, setLimit] = useState(PAGE);
  const rows = useMemo(() => {
    const needle = query.trim().toLowerCase();
    return scan?.findings.filter(row => (fix === "all" || Boolean(row.fixed) === (fix === "fixable"))
      && (severity === "all" || severity === row.severity)
      && (!needle || `${row.cve} ${row.package} ${row.title ?? ""}`.toLowerCase().includes(needle))) ?? [];
  }, [scan, fix, severity, query]);
  useEffect(() => setLimit(PAGE), [fix, severity, query]);
  if (!scan) return <Empty icon={<ScanLine size={24} />} title="No scan results" text="Run Fix vulnerabilities or Rescan to see findings." />;
  return <>
    <div className="panel-head split filters">
      <div className="inline"><span className="count">{rows.length} shown</span>
        <CopyButton disabled={!rows.length} label="Copy to clipboard" text={() => findingsCsv(rows)} />
        <button type="button" className="ghost" disabled={!rows.length} onClick={() => {
          const link = document.createElement("a");
          link.href = URL.createObjectURL(new Blob([findingsCsv(rows)], { type: "text/csv;charset=utf-8" }));
          link.download = `${name.replace(/[^a-zA-Z0-9._-]+/g, "_")}-vulnerabilities.csv`;
          link.click();
          setTimeout(() => URL.revokeObjectURL(link.href), 1000);
        }}><Download size={14} /> Download CSV</button>
      </div>
      <div className="inline wrap">
        <label className="search"><Search size={15} /><input value={query} onChange={event => setQuery(event.target.value)} aria-label="Search findings" placeholder="CVE or package…" /></label>
        <select aria-label="Filter by severity" value={severity} onChange={event => setSeverity(event.target.value)}><option value="all">All severities</option>{levels.map(level => <option key={level}>{level}</option>)}</select>
        <select aria-label="Filter by available fixes" value={fix} onChange={event => setFix(event.target.value)}><option value="all">All findings</option><option value="fixable">Fix available</option><option value="unfixable">No fix available</option></select>
      </div>
    </div>
    <div className="scroll"><table>
      <thead><tr><th>Vulnerability</th><th>Severity</th><th>Package</th><th>Installed</th><th>Fixed version</th></tr></thead>
      <tbody>{rows.slice(0, limit).map(row => <FindingRow key={`${row.cve}|${row.package}|${row.installed}|${row.target}`} row={row} />)}</tbody>
    </table></div>
    {rows.length > limit && <div className="more"><button onClick={() => setLimit(value => value + PAGE * 2)}>Show more · {rows.length - limit} remaining</button></div>}
    {rows.length === 0 && <p className="loading">{scan.total ? "No findings match these filters." : "Trivy found no vulnerabilities in this version."}</p>}
  </>;
});

function FindingRow({ row }: { row: Finding }) {
  const link = /^(CVE|GHSA)-/i.test(row.cve) ? `https://avd.aquasec.com/nvd/${row.cve.toLowerCase()}` : undefined;
  return <tr>
    <td title={row.title || undefined}>{link ? <a className="cve" href={link} target="_blank" rel="noreferrer"><code>{row.cve}</code><ExternalLink size={11} /></a> : <code>{row.cve}</code>}</td>
    <td><span className={`severity ${row.severity.toLowerCase()}`}>{row.severity}</span></td>
    <td title={row.target}>{row.package}</td>
    <td><code>{row.installed}</code></td>
    <td>{row.fixed ? <code className="success">{row.fixed}</code> : <span className="muted">No fix available</span>}</td>
  </tr>;
}

// ---------------------------------------------------------------- advanced: custom build & test

function CustomBuild({ image, busy, act }: { image: Image; busy: boolean; act: Act }) {
  const [dockerfile, setDockerfile] = useState<string>();
  const [base, setBase] = useState(image.current_version ?? "");
  const baseVersion = image.versions.find(item => item.id === base) ?? image.versions.find(item => item.id === image.current_version);
  return <section className="panel">
    <div className="panel-head split"><div><small>For changes the automatic fix can't make. The result is scanned and kept as a new version.</small></div>
      <div className="row-actions">
        <Button disabled={busy || !image.scan} icon={<ShieldCheck size={15} />} onClick={() => void act("patch")}>Patch OS packages only</Button>
        {image.ai ? <Button className="primary" disabled={busy || !image.scan} icon={<Wand2 size={15} />} onClick={() => void act("rebuild")}>Generate with Gemini</Button>
          : <Link className="button" to="/integrations"><Wand2 size={15} /> Connect Gemini</Link>}
      </div></div>
    {image.ai && <p className="panel-note">Gemini reads the vulnerabilities still in the current version and writes this Dockerfile to remove them: upgrading libraries in place, removing what the app doesn't need, or moving it to a cleaner base. CIF builds, rescans and checks each attempt, shows Gemini the result, and tries up to 5 times. Only an improvement that still works is kept.</p>}
    <form className="panel-body" onSubmit={event => { event.preventDefault(); void act("build", { dockerfile: dockerfile ?? image.dockerfile, base: baseVersion?.id }); }}>
      <label className="inline-label">Build on<select value={baseVersion?.id ?? ""} onChange={event => setBase(event.target.value)}>
        {[...image.versions].reverse().map(item => <option key={item.id} value={item.id}>v{item.number} · {kindLabel[item.kind]}{item.id === image.current_version ? " (current)" : ""}</option>)}
      </select></label>
      <textarea className="editor" aria-label="Dockerfile" spellCheck={false} rows={8} value={dockerfile ?? image.dockerfile} onChange={event => setDockerfile(event.target.value)}
        onKeyDown={event => { if ((event.metaKey || event.ctrlKey) && event.key === "Enter") event.currentTarget.form?.requestSubmit(); }} />
      <small><code>FROM cif-current</code> means v{baseVersion?.number}. The build context is empty. <kbd>⌘</kbd>+<kbd>Enter</kbd> builds.</small>
      <div className="form-actions"><Button className="primary" disabled={busy} icon={<FileCode size={15} />}>Build and scan</Button></div>
    </form>
  </section>;
}

const presets = ["/bin/sh -c 'test -r /etc/os-release'", "/bin/sh -c 'cat /etc/os-release'"];

function TestCommand({ image, busy, act }: { image: Image; busy: boolean; act: Act }) {
  const [command, setCommand] = useState<string>();
  const value = command ?? image.validation_command ?? "";
  return <section className="panel"><div className="panel-head"><small>When set, CIF runs it after every change instead of the built-in entrypoint check. It runs isolated, with no network and a 60-second limit. Exit code 0 passes.</small></div>
    <form className="panel-body" onSubmit={event => { const payload = formData(event); void act("validate", payload); }}>
      <input className="mono" name="command" required value={value} onChange={event => setCommand(event.target.value)} aria-label="Test command" placeholder="e.g. /usr/bin/myapp --version" spellCheck={false} autoCapitalize="none" />
      <div className="inline wrap presets"><small>Examples:</small>{presets.map(preset => <button type="button" key={preset} className="chip-button" onClick={() => setCommand(preset)}><code>{preset}</code></button>)}</div>
      {image.validation && <div className={`result ${image.validation.state === "passed" ? "success" : "failed"}`}>
        {image.validation.state === "passed" ? <CircleCheck size={16} /> : <OctagonX size={16} />}
        <span>{image.validation.state === "passed" ? "Passed" : "Failed"} <Ago date={image.validation.at} /> · <code>{image.validation.command}</code></span>
      </div>}
      <div className="form-actions"><Button className="primary" disabled={busy} icon={<ShieldCheck size={15} />}>Run test</Button></div>
    </form>
  </section>;
}

// ---------------------------------------------------------------- publish

function PublishModal({ image, close, act }: { image: Image; close: () => void; act: Act }) {
  const registries = useResource<Registry[]>("/registries");
  const [registry, setRegistry] = useState("");
  const submit = useSubmit();
  const activeRegistry = registries.data?.find(item => item.id === registry);
  useEffect(() => { if (!registry && registries.data?.length) setRegistry(registries.data[0].id); }, [registries.data, registry]);
  const blocked = image.blockers.length > 0;
  return <Modal title="Publish image" close={close}>
    {blocked ? <div className="notice"><strong>Not ready yet</strong><ul>{image.blockers.map(reason => <li key={reason}>{reason}</li>)}</ul></div>
      : <p>Push v{image.versions.find(item => item.id === image.current_version)?.number} to a private registry.</p>}
    {registries.data?.length === 0 ? <Empty icon={<CloudUpload size={22} />} title="No registries yet" text="Add the registry you want to publish to." action={<Link className="button" to="/integrations">Add a registry <ArrowRight size={14} /></Link>} /> :
      <form onSubmit={event => {
        const payload = formData(event);
        void submit.submit(async () => { if (await act("publish", payload)) close(); });
      }}>
        <label>Registry<select name="registry" required value={registry} onChange={event => setRegistry(event.target.value)}>{registries.data?.map(item => <option value={item.id} key={item.id}>{item.name} · {item.host}</option>)}</select></label>
        <div className="fields"><label>Image name<input key={activeRegistry?.kind} name="name" defaultValue={activeRegistry?.kind === "ICR" && !image.name.includes("/") ? `namespace/${image.name}` : image.name} required spellCheck={false} /></label><label>Tag<input name="tag" defaultValue={image.tag} required spellCheck={false} /></label></div>
        {activeRegistry?.username && <label>{activeRegistry.kind === "ICR" ? "IBM Cloud API key" : `Password or token for ${activeRegistry.username}`}<input key={registry} name="password" type="password" autoComplete="off" required /></label>}
        {activeRegistry && <small>Pushes to <code>{activeRegistry.host}/…</code>. Credentials are used once and never stored.</small>}
        <ErrorMessage text={registries.error || submit.error} />
        <div className="form-actions"><button type="button" onClick={close}>Cancel</button><Button className="primary" busy={submit.working} disabled={blocked || !activeRegistry} icon={<CloudUpload size={15} />}>Publish</Button></div>
      </form>}
    {image.publications.length > 0 && <div className="history"><h3>Published before</h3>{image.publications.slice(0, 5).map(item => <div className="split" key={item.at + item.destination}>
      <span className="inline"><code>{item.destination}</code>{item.version && <span className="count">v{item.version}</span>}</span><Ago date={item.at} />
    </div>)}</div>}
  </Modal>;
}

// ---------------------------------------------------------------- versions & activity

function VersionsTab({ image, busy, onChange }: { image: Image; busy: boolean; onChange: () => void }) {
  const operation = useSubmit();
  const toast = useToast();
  const [removing, setRemoving] = useState<Version>();
  const [open, setOpen] = useState<string>();
  const run = (task: () => Promise<unknown>, message: string) => operation.submit(async () => { await task(); onChange(); toast(message); });
  return <section className="panel">
    <div className="panel-head"><small>Every change is kept. Use any version to roll back.</small></div>
    <ErrorMessage text={operation.error} />
    <div className="scroll"><table>
      <thead><tr><th>Version</th><th>Origin</th><th>Findings</th><th>Test</th><th>Created</th><th aria-label="Actions" /></tr></thead>
      <tbody>{[...image.versions].reverse().map(item => {
        const isCurrent = item.id === image.current_version;
        const parent = image.versions.find(other => other.id === item.parent);
        return [<tr key={item.id} className={isCurrent ? "current" : undefined}>
          <td><strong>v{item.number}</strong>{isCurrent && <span className="badge">current</span>}<small className="block-id" title={item.image_id}>{short(item.image_id)}</small></td>
          <td>{kindLabel[item.kind]}{item.kind === "upgrade" && item.source && <small> {item.source.split(":").at(-1)}</small>}{parent && <small> on v{parent.number}</small>}</td>
          <td><SeverityChips counts={item.scan?.counts} /></td>
          <td>{item.validation ? <span className={item.validation.state === "passed" ? "success" : "failed"}>{item.validation.state}</span> : <span className="muted">—</span>}</td>
          <td><Ago date={item.at} /></td>
          <td className="row-actions">
            {item.dockerfile && <button className="icon-button" aria-label={`Show changes for v${item.number}`} title="What changed" aria-expanded={open === item.id} onClick={() => setOpen(open === item.id ? undefined : item.id)}><FileCode size={15} /></button>}
            {!isCurrent && <Button disabled={busy} busy={operation.working} icon={<RotateCcw size={14} />} onClick={() => void run(() => api(`/images/${image.id}/versions/${item.id}/activate`, "POST"), `v${item.number} is now current`)}>Use this</Button>}
            {!isCurrent && item.image_id !== image.original_id && <button className="icon-button" disabled={busy} aria-label={`Remove v${item.number}`} title="Remove version" onClick={() => setRemoving(item)}><Trash2 size={15} /></button>}
          </td>
        </tr>, open === item.id && <tr key={item.id + "-file"} className="expanded"><td colSpan={6}><pre className="code-block">{item.dockerfile}</pre></td></tr>];
      })}</tbody>
    </table></div>
    {removing && <Modal title={`Remove v${removing.number}`} close={() => setRemoving(undefined)}>
      <p>Delete v{removing.number} and its scan results? Its local Docker tag is removed to free disk space.</p>
      <div className="form-actions"><button onClick={() => setRemoving(undefined)}>Cancel</button>
        <Button className="danger" busy={operation.working} icon={<Trash2 size={15} />} onClick={() => void run(() => api(`/images/${image.id}/versions/${removing.id}`, "DELETE"), `Removed v${removing.number}`).then(() => setRemoving(undefined))}>Remove version</Button></div>
    </Modal>}
  </section>;
}

function ActivityTab({ image, viewing, view }: { image: Image; viewing?: string; view: (job: Job) => void }) {
  if (!image.history.length) return <section className="panel"><Empty icon={<History size={24} />} title="No activity yet" text="Operations on this image appear here." /></section>;
  return <section className="panel">
    <ul className="activity">{image.history.map(job => <li key={job.id}>
      <button className={viewing === job.id ? "selected" : undefined} onClick={() => view(job)}>
        <StateIcon state={job.state} /><strong>{actionLabels[job.action] ?? job.action}</strong>
        <span className={`state ${job.state}`}>{job.state}</span>
        <span className="muted">{job.finished ? duration(job) : ""}</span>
        <Ago date={job.started} />
      </button>
    </li>)}</ul>
  </section>;
}

function StateIcon({ state }: { state: Job["state"] }) {
  if (state === "queued" || state === "running") return <Spinner size={14} />;
  if (state === "succeeded") return <CircleCheck size={14} className="success" />;
  if (state === "failed") return <OctagonX size={14} className="failed" />;
  return <CircleDot size={14} className="muted" />;
}

// ---------------------------------------------------------------- log

function LogPanel({ job, lines, skipped, isHistory }: { job: Job; lines?: string[]; skipped: number; isHistory: boolean }) {
  const running = isActive(job);
  const now = useNow(running);
  const box = useRef<HTMLPreElement>(null);
  const stick = useRef(true);
  useLayoutEffect(() => {
    const element = box.current;
    if (element && stick.current) element.scrollTop = element.scrollHeight;
  }, [lines]);
  useEffect(() => { stick.current = true; }, [job.id]);
  const rendered = useMemo(() => (lines ?? []).map((line, index) => <div key={index} className={line.startsWith("$ ") ? "cmd" : line.startsWith("› ") ? "note" : /error|failed|fatal|denied|exited with code/i.test(line) ? "err" : undefined}>{line || " "}</div>), [lines]);
  return <section className="panel terminal">
    <div className="panel-head inline"><StateIcon state={job.state} /><strong>{actionLabels[job.action] ?? job.action}</strong><code>{job.state} · {duration(job, now)}{isHistory ? " · earlier run" : ""}</code>
      <span className="spacer" /><CopyButton disabled={!lines?.length} label="Copy log" text={() => (lines ?? []).join("\n") + "\n"} /></div>
    <pre ref={box} aria-label="Execution log" onScroll={event => { const element = event.currentTarget; stick.current = element.scrollHeight - element.scrollTop - element.clientHeight < 40; }}>
      {skipped > 0 && <div className="muted">… {skipped} earlier lines not shown</div>}
      {lines === undefined ? <div className="muted">Loading…</div> : rendered.length ? rendered : <div className="muted">{running ? "Waiting for output…" : "No output."}</div>}
    </pre>
  </section>;
}
