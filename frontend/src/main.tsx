import "@fontsource-variable/geist";
import "@fontsource-variable/geist-mono";
import "./style.css";
import { useEffect, useRef, useState, type FormEvent, type ReactNode } from "react";
import { createRoot } from "react-dom/client";
import { BrowserRouter, Link, NavLink, Navigate, Route, Routes, useNavigate, useParams } from "react-router";
import { motion, MotionConfig } from "motion/react";
import { ArrowDownToLine, ArrowLeft, ArrowRight, Box, ChevronRight, CircleHelp, CloudUpload, Database, FileCode, Fingerprint, Layers3, Plus, ScanLine, Search, Settings2, ShieldCheck, Terminal, Trash2, X } from "lucide-react";
import dragon from "./dragon.png";

const levels = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"] as const;
type Level = typeof levels[number];
type Finding = { cve: string; package: string; severity: Level; installed: string; fixed: string; target: string; type: string; class: string };
type Scan = { findings: Finding[]; at: string };
type Job = { action: string; state: string; logs: string[] };
type Image = {
  id: string; name: string; source: string; registry: string; tag: string; created: string;
  original_id: string | null; current_id: string | null; baseline: Scan | null; scan: Scan | null;
  validation: { state: string; command: string } | null; dockerfile: string;
  publications: { destination: string; at: string; image_id: string }[]; job: Job | null; blockers: string[];
};
type Registry = { id: string; name: string; kind: string; host: string; username: string };
type Policy = Record<Lowercase<Level>, number> & { require_validation: boolean };

async function api<T>(path: string, method = "GET", body?: unknown): Promise<T> {
  const response = await fetch("/api" + path, { method, headers: { "Content-Type": "application/json" }, body: body === undefined ? undefined : JSON.stringify(body) });
  const data = await response.json();
  if (!response.ok) {
    const detail = data.detail;
    throw new Error(Array.isArray(detail) ? detail.map(item => `${item.loc.at(-1)} · ${item.msg}`).join(" / ") : detail || "Request failed");
  }
  return data;
}

function useResource<T>(path: string, refresh = false) {
  const [record, setRecord] = useState<{ path: string; data?: T; error?: string }>();
  useEffect(() => {
    let active = true;
    let timer: number;
    async function load() {
      try {
        const data = await api<T>(path);
        if (active) setRecord({ path, data });
      } catch (error) {
        if (active) setRecord(previous => ({ path, data: previous?.path === path ? previous.data : undefined, error: String(error instanceof Error ? error.message : error) }));
      } finally {
        if (active && refresh) timer = window.setTimeout(load, 1600);
      }
    }
    void load();
    return () => { active = false; window.clearTimeout(timer); };
  }, [path, refresh]);
  return {
    data: record?.path === path ? record.data : undefined,
    error: record?.path === path ? record.error : undefined,
    setData: (data: T) => setRecord({ path, data }),
  };
}

function ErrorMessage({ text }: { text?: string }) {
  return text ? <p role="alert" className="notice error">{text}</p> : null;
}

function Heading({ title, description, action }: { title: string; description: string; action?: ReactNode }) {
  return <div className="heading"><div><h1>{title}</h1><p>{description}</p></div>{action}</div>;
}

function Empty({ icon, title, text, action }: { icon: ReactNode; title: string; text: string; action?: ReactNode }) {
  return <div className="empty"><div className="empty-icon">{icon}</div><h3>{title}</h3><p>{text}</p>{action}</div>;
}

function Modal({ title, children, close }: { title: string; children: ReactNode; close: () => void }) {
  const dialog = useRef<HTMLDialogElement>(null);
  useEffect(() => { dialog.current?.showModal(); }, []);
  return <dialog className="dialog" ref={dialog} aria-label={title} onCancel={event => { event.preventDefault(); close(); }} onMouseDown={event => { if (event.currentTarget === event.target) close(); }}>
    <motion.section className="modal" initial={{ opacity: 0, y: 8 }} animate={{ opacity: 1, y: 0 }}>
      <div className="split"><h2>{title}</h2><button className="icon-button" aria-label="Close" onClick={close}><X size={17} /></button></div>{children}
    </motion.section>
  </dialog>;
}

function useSubmit() {
  const [working, setWorking] = useState(false);
  const [error, setError] = useState("");
  async function submit(task: () => Promise<void>) {
    setWorking(true);
    setError("");
    try { await task(); }
    catch (error) { setError(error instanceof Error ? error.message : String(error)); }
    finally { setWorking(false); }
  }
  return { working, error, submit };
}

function formData(event: FormEvent<HTMLFormElement>) {
  event.preventDefault();
  return Object.fromEntries(new FormData(event.currentTarget));
}

function status(image: Image) {
  if (image.job?.state === "running") return ["Running", "running"];
  if (image.job?.state === "failed") return ["Needs attention", "failed"];
  if (image.publications.some(item => item.image_id === image.current_id)) return ["Published", "success"];
  if (image.scan) return ["Scanned", "success"];
  return ["Imported", ""];
}

function Status({ image }: { image: Image }) {
  const [label, tone] = status(image);
  return <span className={`status ${tone}`}><i />{label}</span>;
}

function DateText({ date }: { date: string }) {
  return <time dateTime={date}>{new Date(date).toLocaleDateString(undefined, { month: "short", day: "numeric", year: "numeric" })}</time>;
}

function Inventory() {
  const { data, error } = useResource<Image[]>("/images", true);
  const [query, setQuery] = useState("");
  const [open, setOpen] = useState(false);
  const create = useSubmit();
  const navigate = useNavigate();
  const filtered = data?.filter(image => image.source.includes(query.trim().toLowerCase()));
  const importButton = <button className="primary" onClick={() => setOpen(true)}><Plus size={16} /> Import image</button>;
  return <>
    <Heading title="Images" description="Import, remediate and publish container images." action={importButton} />
    <div className="pipeline" aria-label="Image workflow">
      {[[ArrowDownToLine, "Import", "Pull a public image"], [ScanLine, "Scan", "Find vulnerabilities"], [ShieldCheck, "Remediate", "Patch and validate"], [CloudUpload, "Publish", "Push an approved image"]].map(([Icon, title, description], index) => {
        const StepIcon = Icon as typeof Box;
        return <div className="step" key={String(title)}><div className="tile"><StepIcon size={18} /></div><div><strong>{String(title)}</strong><small>{String(description)}</small></div>{index < 3 && <ChevronRight className="step-arrow" size={15} />}</div>;
      })}
    </div>
    <ErrorMessage text={error} />
    <section className="panel inventory">
      <div className="panel-head split"><div className="inline"><Layers3 size={17} /><h2>Image inventory</h2>{data && <span className="count">{data.length}</span>}</div><label className="search"><Search size={15} /><input value={query} onChange={event => setQuery(event.target.value)} aria-label="Search images" placeholder="Search images…" /></label></div>
      <div className="scroll"><table><thead><tr><th>Image</th><th>Tag</th><th>Source registry</th><th>Status</th><th>Imported</th><th aria-label="Open image" /></tr></thead>
        <tbody>{filtered?.map(image => <tr key={image.id}><td><Link className="image-link" to={`/images/${image.id}`}><Box size={16} />{image.name}</Link></td><td><code className="tag">{image.tag}</code></td><td>{image.registry}</td><td><Status image={image} /></td><td><DateText date={image.created} /></td><td><Link to={`/images/${image.id}`} aria-label={`Open ${image.source}`}><ArrowRight size={16} /></Link></td></tr>)}</tbody>
      </table></div>
      {!data && !error && <p className="loading">Loading inventory…</p>}
      {filtered?.length === 0 && <Empty icon={<Box size={26} />} title={query ? "No matching images" : "No images imported"} text={query ? "Try a different image name or tag." : "Import an image from Docker Hub or Quay.io to start a scan."} action={!query && <button onClick={() => setOpen(true)}><Plus size={15} /> Import image</button>} />}
    </section>
    {open && <Modal title="Import image" close={() => setOpen(false)}>
      <p>Pull an image into the factory from a public registry.</p>
      <form onSubmit={event => { const payload = formData(event); void create.submit(async () => { const result = await api<{ id: string }>("/images", "POST", payload); navigate(`/images/${result.id}`); }); }}>
        <label>Source registry<select name="registry"><option value="docker.io">Docker Hub</option><option value="quay.io">Quay.io</option></select></label>
        <div className="fields"><label>Image name<input autoFocus name="name" placeholder="e.g. library/alpine" required /></label><label>Tag<input name="tag" defaultValue="latest" required /></label></div>
        <ErrorMessage text={create.error} /><div className="form-actions"><button type="button" onClick={() => setOpen(false)}>Cancel</button><button className="primary" disabled={create.working}><ArrowDownToLine size={15} /> Import image</button></div>
      </form>
    </Modal>}
  </>;
}

function Findings({ scan }: { scan: Scan | null }) {
  const [filter, setFilter] = useState("all");
  const [severity, setSeverity] = useState("all");
  if (!scan) return <Empty icon={<ScanLine size={24} />} title="No scan results" text="Scan the current image to see vulnerable packages and available fixes." />;
  const rows = scan.findings.filter(row => (filter === "all" || Boolean(row.fixed) === (filter === "fixable")) && (severity === "all" || severity === row.severity));
  return <>
    <div className="summary">{levels.map(level => <div key={level}><span className={level.toLowerCase()}>{level.toLowerCase()}</span><strong>{scan.findings.filter(row => row.severity === level).length}</strong></div>)}</div>
    <div className="panel-head split"><h2>Findings <span className="count">{rows.length}</span></h2><div className="inline"><select aria-label="Filter by severity" value={severity} onChange={event => setSeverity(event.target.value)}><option value="all">All severities</option>{levels.map(level => <option key={level}>{level}</option>)}</select><select aria-label="Filter by available fixes" value={filter} onChange={event => setFilter(event.target.value)}><option value="all">All findings</option><option value="fixable">Fix available</option><option value="unfixable">No fix available</option></select></div></div>
    <div className="scroll"><table><thead><tr><th>Vulnerability</th><th>Severity</th><th>Package</th><th>Installed</th><th>Fixed version</th></tr></thead><tbody>
      {rows.map(row => <tr key={JSON.stringify(row)}><td><code>{row.cve}</code></td><td><span className={`severity ${row.severity.toLowerCase()}`}>{row.severity}</span></td><td title={row.target}>{row.package}</td><td><code>{row.installed}</code></td><td>{row.fixed ? <code className="success">{row.fixed}</code> : "No fix available"}</td></tr>)}
    </tbody></table></div>
    {rows.length === 0 && <p className="loading">No findings match these filters.</p>}
  </>;
}

function Comparison({ baseline, current }: { baseline: Scan; current: Scan }) {
  const key = (row: Finding) => JSON.stringify([row.cve, row.package, row.type, row.target.split(" (")[0]]);
  const before = new Set(baseline.findings.map(key));
  const after = new Set(current.findings.map(key));
  const changes = [
    ...baseline.findings.filter(row => !after.has(key(row))).map(row => ({ row, label: "Resolved" })),
    ...current.findings.filter(row => !before.has(key(row))).map(row => ({ row, label: "New" })),
  ];
  return <div className="comparison">
    <h3>Original vs. current scan</h3>
    <div className="summary">{levels.map(level => <div key={level}><span className={level.toLowerCase()}>{level.toLowerCase()}</span><strong>{baseline.findings.filter(row => row.severity === level).length} <ArrowRight size={14} /> {current.findings.filter(row => row.severity === level).length}</strong></div>)}</div>
    {changes.length > 0 && <details className="changes"><summary>Changed findings ({changes.length})</summary><div className="scroll"><table><thead><tr><th>Vulnerability</th><th>Package</th><th>Severity</th><th>Change</th></tr></thead><tbody>
      {changes.map(({ row, label }) => <tr key={JSON.stringify([row, label])}><td><code>{row.cve}</code></td><td>{row.package}</td><td><span className={row.severity.toLowerCase()}>{row.severity}</span></td><td className={label === "Resolved" ? "success" : "high"}>{label}</td></tr>)}
    </tbody></table></div></details>}
  </div>;
}

function DetailRoute() {
  const { id } = useParams();
  return <Detail key={id} id={id!} />;
}

function Detail({ id }: { id: string }) {
  const path = `/images/${id}`;
  const { data: image, error, setData } = useResource<Image>(path, true);
  const registries = useResource<Registry[]>("/registries", true);
  const operation = useSubmit();
  const [tab, setTab] = useState("Scan");
  const [dockerfile, setDockerfile] = useState<string>();
  const [registry, setRegistry] = useState("");
  const [command, setCommand] = useState<string>();
  const activeRegistry = registries.data?.find(item => item.id === registry);
  function act(action: string, payload?: object) {
    void operation.submit(async () => {
      await api(`${path}/actions`, "POST", { ...payload, action });
      setData(await api<Image>(path));
    });
  }
  if (!image) return <><Link className="back" to="/images"><ArrowLeft size={15} /> Images</Link><ErrorMessage text={error} />{!error && <p className="loading">Loading image…</p>}</>;
  const busy = image.job?.state === "running" || operation.working;
  const patched = image.original_id !== image.current_id;
  const canPatch = image.scan?.findings.some(row => row.fixed && row.class === "os-pkgs" && ["alpine", "debian", "ubuntu"].includes(row.type));
  return <>
    <Link className="back" to="/images"><ArrowLeft size={15} /> Back to images</Link>
    <Heading title={`${image.name}:${image.tag}`} description={image.source} action={<Status image={image} />} />
    <div className="identity"><Fingerprint size={15} /><code>{image.current_id || "Waiting for import"}</code><span>{patched ? "Remediated image" : "Source image"}</span></div>
    <ErrorMessage text={error || operation.error} />
    {!image.current_id ? <section className="panel"><Empty icon={<ArrowDownToLine size={25} />} title={busy ? "Importing image" : "Import did not complete"} text={busy ? "Docker is pulling the source image." : "Review the execution logs and retry the import."} action={!busy && <button onClick={() => act("import")}>Retry import</button>} /></section> : <>
      <nav className="tabs" aria-label="Image operations">{[[ScanLine, "Scan"], [FileCode, "Remediate"], [ShieldCheck, "Validate"], [CloudUpload, "Publish"]].map(([Icon, name]) => {
        const TabIcon = Icon as typeof Box;
        return <button key={String(name)} aria-current={tab === name ? "page" : undefined} onClick={() => setTab(String(name))}><TabIcon size={15} />{String(name)}</button>;
      })}</nav>
      {tab === "Scan" && <section className="panel">
        <div className="panel-head split"><div><h2>Vulnerabilities</h2>{image.scan && <small>Last scanned <DateText date={image.scan.at} /></small>}</div><button className="primary" disabled={busy} onClick={() => act("scan")}><ScanLine size={15} />{image.scan ? "Rescan image" : "Scan image"}</button></div>
        <Findings scan={image.scan} />
      </section>}
      {tab === "Remediate" && <section className="panel">
        <div className="panel-head split"><div><h2>Remediate image</h2><small>Automatic patching supports Alpine, Debian and Ubuntu OS packages.</small></div><button disabled={busy || !canPatch} onClick={() => { setDockerfile(undefined); act("patch"); }}><ShieldCheck size={15} /> Auto-patch</button></div>
        {image.baseline && image.scan && <Comparison baseline={image.baseline} current={image.scan} />}
        <form className="panel-body" onSubmit={event => { event.preventDefault(); act("build", { dockerfile: dockerfile ?? image.dockerfile }); }}>
          <label>Dockerfile<textarea className="editor" spellCheck={false} rows={9} value={dockerfile ?? image.dockerfile} onChange={event => setDockerfile(event.target.value)} /></label>
          <small>Use <code>FROM cif-current</code> to extend the current local image. Builds use an empty local context and are rescanned automatically.</small>
          <div className="form-actions"><button className="primary" disabled={busy || !image.baseline}><FileCode size={15} /> Build and rescan</button></div>
        </form>
      </section>}
      {tab === "Validate" && <section className="panel"><div className="panel-head"><h2>Functional validation</h2><small>Run a command inside an isolated container. Exit code zero passes the check.</small></div>
        <form className="panel-body" onSubmit={event => { const payload = formData(event); act("validate", payload); }}>
          <label>Command<input className="mono" name="command" required value={command ?? image.validation?.command ?? ""} onChange={event => setCommand(event.target.value)} placeholder="e.g. /bin/sh -c 'test -r /etc/os-release'" /></label>
          {image.validation && <p className={image.validation.state === "passed" ? "success" : "failed"}>Last result · {image.validation.state}</p>}
          <div className="form-actions"><button className="primary" disabled={busy}><ShieldCheck size={15} /> Run validation</button></div>
        </form></section>}
      {tab === "Publish" && <section className="panel"><div className="panel-head"><h2>Publish image</h2><small>Push the current image to a configured private registry.</small></div>
        <form className="panel-body" onSubmit={event => { const payload = formData(event); event.currentTarget.reset(); act("publish", payload); }}>
          {image.blockers.length > 0 && <div className="notice"><strong>Publication blocked</strong><ul>{image.blockers.map(reason => <li key={reason}>{reason}</li>)}</ul></div>}
          <ErrorMessage text={registries.error} />
          <label>Destination registry<select name="registry" required value={registry} onChange={event => setRegistry(event.target.value)}><option value="">Select a registry</option>{registries.data?.map(item => <option value={item.id} key={item.id}>{item.name} · {item.host}</option>)}</select></label>
          {registries.data?.length === 0 && <Link to="/registries" className="back">Configure a registry <ArrowRight size={14} /></Link>}
          <div className="fields"><label>Destination image<input name="name" defaultValue={image.name} required /></label><label>Tag<input name="tag" defaultValue={image.tag} required /></label></div>
          {activeRegistry?.username && <label>Password or token for {activeRegistry.username}<input key={registry} name="password" type="password" autoComplete="off" required /></label>}
          <div className="form-actions"><button className="primary" disabled={busy || !!image.blockers.length || !activeRegistry}><CloudUpload size={15} /> Publish image</button></div>
        </form>
        {image.publications.length > 0 && <div className="panel-body history"><h3>Publication history</h3>{image.publications.map(item => <div className="split" key={item.at}><code>{item.destination}</code><DateText date={item.at} /></div>)}</div>}
      </section>}
    </>}
    {image.job && <section className="panel terminal"><div className="panel-head split"><div className="inline"><Terminal size={16} /><h2>Execution log</h2></div><code>{image.job.action} · {image.job.state}</code></div><pre aria-label="Latest execution log">{image.job.logs.join("\n") || "Waiting for output…"}</pre></section>}
  </>;
}

function Registries() {
  const { data, error, setData } = useResource<Registry[]>("/registries");
  const [open, setOpen] = useState(false);
  const [remove, setRemove] = useState<Registry>();
  const operation = useSubmit();
  const registryButton = <button className="primary" onClick={() => setOpen(true)}><Plus size={16} /> Add registry</button>;
  return <>
    <Heading title="Registries" description="Configure destinations for approved images." action={registryButton} />
    <ErrorMessage text={error} />
    <section className="panel"><div className="panel-head inline"><Database size={17} /><h2>Destination registries</h2>{data && <span className="count">{data.length}</span>}</div>
      <div className="scroll"><table><thead><tr><th>Name</th><th>Type</th><th>Endpoint</th><th>Username</th><th aria-label="Actions" /></tr></thead><tbody>{data?.map(item => <tr key={item.id}><td>{item.name}</td><td>{item.kind === "Nexus" ? "Sonatype Nexus" : "OCI registry"}</td><td><code>{item.host}</code></td><td>{item.username || "—"}</td><td><button className="icon-button" aria-label={`Remove ${item.name}`} onClick={() => setRemove(item)}><Trash2 size={15} /></button></td></tr>)}</tbody></table></div>
      {data?.length === 0 && <Empty icon={<Database size={24} />} title="No destinations configured" text="Add a private OCI registry or a Sonatype Nexus Docker endpoint." />}
      {!data && !error && <p className="loading">Loading registries…</p>}
    </section>
    {open && <Modal title="Add registry" close={() => setOpen(false)}><form onSubmit={event => {
      const payload = formData(event);
      void operation.submit(async () => { await api("/registries", "POST", payload); setData(await api("/registries")); setOpen(false); });
    }}>
      <label>Display name<input autoFocus name="name" required placeholder="e.g. Production registry" /></label>
      <label>Registry type<select name="kind"><option value="OCI">OCI registry</option><option value="Nexus">Sonatype Nexus</option></select></label>
      <label>Docker endpoint<input name="host" required placeholder="registry.example.com:5000" /></label>
      <small>Enter a hostname and optional port. For Nexus, use the hosted Docker repository connector or its reverse-proxy hostname.</small>
      <label>Username<input name="username" placeholder="Optional" /></label>
      <ErrorMessage text={operation.error} /><div className="form-actions"><button type="button" onClick={() => setOpen(false)}>Cancel</button><button className="primary" disabled={operation.working}>Save registry</button></div>
    </form></Modal>}
    {remove && <Modal title="Remove registry" close={() => setRemove(undefined)}><p>Remove {remove.name} from the available publication destinations?</p><ErrorMessage text={operation.error} /><div className="form-actions"><button onClick={() => setRemove(undefined)}>Cancel</button><button className="primary" disabled={operation.working} onClick={() => void operation.submit(async () => { await api(`/registries/${remove.id}`, "DELETE"); setData(await api("/registries")); setRemove(undefined); })}>Remove registry</button></div></Modal>}
  </>;
}

function Settings() {
  const { data, error, setData } = useResource<Policy>("/settings");
  const operation = useSubmit();
  const [saved, setSaved] = useState(false);
  return <>
    <Heading title="Settings" description="Set the rules an image must meet before publication." />
    <ErrorMessage text={error} />
    <section className="panel"><div className="panel-head"><h2>Publication policy</h2><small>Set the maximum number of findings allowed at each severity.</small></div>
      {data && <form className="panel-body" onChange={() => setSaved(false)} onSubmit={event => {
        const values = formData(event);
        const limits = Object.fromEntries(levels.map(level => [level.toLowerCase(), Number(values[level.toLowerCase()])]));
        void operation.submit(async () => { setData(await api("/settings", "PUT", { ...limits, require_validation: values.require_validation === "on" })); setSaved(true); });
      }}>
        <div className="policy-grid">{levels.map(level => <label key={level} className={level.toLowerCase()}>{level.toLowerCase()}<input type="number" min="0" step="1" name={level.toLowerCase()} required defaultValue={data[level.toLowerCase() as Lowercase<Level>]} /></label>)}</div>
        <label className="checkbox"><input type="checkbox" name="require_validation" defaultChecked={data.require_validation} /> Require passing functional validation</label>
        <small>Failed validation blocks publication in all cases.</small>
        <ErrorMessage text={operation.error} /><div className="form-actions">{saved && <span role="status" className="success">Policy saved</span>}<button className="primary" disabled={operation.working}>Save policy</button></div>
      </form>}
    </section>
  </>;
}

function App() {
  return <BrowserRouter><MotionConfig reducedMotion="user"><div className="shell">
    <aside className="sidebar"><Link className="brand" to="/images"><span className="brand-mark"><img src={dragon} alt="" /></span><span><strong>Dracarys CIF</strong><small>Container Image Factory</small></span></Link>
      <nav aria-label="Primary navigation"><NavLink to="/images"><Box size={17} /> <span>Images</span></NavLink><NavLink to="/registries"><Database size={17} /> <span>Registries</span></NavLink><NavLink to="/settings"><Settings2 size={17} /> <span>Settings</span></NavLink></nav>
      <div className="sidebar-foot"><span className="inline"><Terminal size={15} /> Local workspace</span></div>
    </aside>
    <div className="workspace"><header className="topbar"><span className="inline"><Layers3 size={15} /> Workspace <ChevronRight size={13} /> <strong>Image Factory</strong></span><a className="icon-button" href="/docs" target="_blank" rel="noreferrer" aria-label="API documentation" title="API documentation"><CircleHelp size={18} /></a></header>
      <main><Routes><Route index element={<Navigate to="/images" replace />} /><Route path="/images" element={<Inventory />} /><Route path="/images/:id" element={<DetailRoute />} /><Route path="/registries" element={<Registries />} /><Route path="/settings" element={<Settings />} /><Route path="*" element={<Navigate to="/images" replace />} /></Routes></main>
    </div>
  </div></MotionConfig></BrowserRouter>;
}

createRoot(document.getElementById("root")!).render(<App />);
