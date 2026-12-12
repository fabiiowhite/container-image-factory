import { useMemo, useState } from "react";
import { Link, useNavigate } from "react-router";
import { AnimatePresence, motion } from "motion/react";
import { ArrowDownToLine, CloudUpload, Plus, Search, Sparkles, Trash2 } from "lucide-react";
import { api, isActive, useResource, type ImageSummary, type Job } from "./api";
import { Button, ErrorMessage, formData, Modal, SeverityBar, Spinner, Status, status, useSubmit, useToast } from "./ui";

export function Inventory() {
  const [fast, setFast] = useState(false);
  const { data, error, setData, reload } = useResource<ImageSummary[]>("/images", fast ? 1500 : 20000);
  const anyActive = Boolean(data?.some(image => isActive(image.job)));
  if (anyActive !== fast) setFast(anyActive);
  const [query, setQuery] = useState("");
  const [open, setOpen] = useState(false);
  const [removing, setRemoving] = useState<ImageSummary>();
  const create = useSubmit();
  const removal = useSubmit();
  const rowAction = useSubmit();
  const [starting, setStarting] = useState<string>();
  const sources = useResource<{ host: string; label: string }[]>("/sources");
  const [source, setSource] = useState("docker.io");
  const toast = useToast();
  const navigate = useNavigate();
  const filtered = useMemo(() => {
    const needle = query.trim().toLowerCase();
    return data?.filter(image => !needle || `${image.source} ${image.name}:${image.tag}`.toLowerCase().includes(needle));
  }, [data, query]);
  const startFix = (image: ImageSummary) => { setStarting(image.id); void rowAction.submit(async () => {
    const result = await api<{ job: Job }>(`/images/${image.id}/actions`, "POST", { action: "fix" });
    if (data) setData(data.map(item => item.id === image.id ? { ...item, job: result.job, step: null } : item));
    setFast(true);
  }).finally(() => setStarting(undefined)); };
  const openImport = () => { create.clear(); setOpen(true); };

  return <>
    <div className="page-head">
      <h1>Images</h1>
      <div className="inline">
        {(data?.length ?? 0) > 6 && <label className="search"><Search size={15} /><input value={query} onChange={event => setQuery(event.target.value)} aria-label="Search images" placeholder="Search" /></label>}
        {data?.length !== 0 && <button className="primary" onClick={openImport}><Plus size={16} /> Import</button>}
      </div>
    </div>
    <ErrorMessage text={error || rowAction.error} />

    {data?.length === 0 ? <div className="blank">
      <p>Import an image to scan, fix and publish it.</p>
      <button className="primary big" onClick={openImport}><Plus size={16} /> Import image</button>
    </div> : <ul className="image-list" aria-busy={!data && !error}>
      {!data && !error && [0, 1, 2].map(index => <li key={index} className="image-row"><span className="skeleton" style={{ width: "40%" }} /></li>)}
      <AnimatePresence initial={false}>{filtered?.map(image => {
        const [label, tone] = status({ ...image, scanned: Boolean(image.scan) });
        const running = isActive(image.job);
        const ready = image.current_id && !running && image.scan && image.blockers.length === 0 && !image.published;
        const canFix = image.current_id && !running && !ready && !image.published && (!image.scan || image.hint?.includes("run Fix") || image.job?.state === "failed");
        return <motion.li key={image.id} layout="position" initial={{ opacity: 0 }} animate={{ opacity: 1 }} exit={{ opacity: 0, transition: { duration: .15 } }}
          className="image-row" onClick={event => { if (!(event.target as HTMLElement).closest("a,button")) navigate(`/images/${image.id}`); }}>
          <Link className="image-name" to={`/images/${image.id}`}><span>{image.name}<span className="tag-text">:{image.tag}</span></span>{image.registry !== "docker.io" && <small>{image.registry}</small>}</Link>
          <span className="vuln-count">{image.scan ? <><strong>{image.scan.total}</strong><SeverityBar counts={image.scan.counts} height={4} /></> : <span className="muted">—</span>}</span>
          <Status label={label} tone={tone} />
          <span className="row-actions">
            {running ? <Spinner size={14} />
              : ready ? <button className="primary" onClick={() => navigate(`/images/${image.id}?publish=1`)}><CloudUpload size={14} /> Publish</button>
              : canFix ? <Button className="primary" busy={starting === image.id} disabled={Boolean(starting)} icon={<Sparkles size={14} />} onClick={() => startFix(image)}>Fix</Button>
              : null}
            <button className="icon-button quiet" aria-label={`Remove ${image.source}`} title={running ? "Cancel the running operation first" : "Remove"} disabled={running} onClick={() => { removal.clear(); setRemoving(image); }}><Trash2 size={15} /></button>
          </span>
        </motion.li>;
      })}</AnimatePresence>
      {filtered?.length === 0 && query && <li className="image-row muted">No images match “{query}”.</li>}
    </ul>}

    {open && <Modal title="Import image" close={() => setOpen(false)}>
      <form onSubmit={event => {
        const payload = formData(event);
        void create.submit(async () => { const result = await api<{ id: string }>("/images", "POST", payload); navigate(`/images/${result.id}`); });
      }}>
        <label>From<select autoFocus name="registry" value={source} onChange={event => setSource(event.target.value)}>
          {sources.data?.filter(item => !item.host.endsWith("icr.io")).map(item => <option key={item.host} value={item.host}>{item.label}</option>)}
          {sources.data?.some(item => item.host.endsWith("icr.io")) && <optgroup label="IBM Cloud Container Registry">
            {sources.data.filter(item => item.host.endsWith("icr.io")).map(item => <option key={item.host} value={item.host}>{item.label.split(" · ")[1]} · {item.host}</option>)}
          </optgroup>}
        </select></label>
        <div className="fields"><label>Image<input name="name" placeholder={source === "docker.io" ? "nginx" : source === "ghcr.io" ? "owner/image" : "namespace/image"} required autoCapitalize="none" spellCheck={false} /></label><label>Tag<input name="tag" defaultValue="latest" required spellCheck={false} /></label></div>
        <ErrorMessage text={create.error} />
        <div className="form-actions"><button type="button" onClick={() => setOpen(false)}>Cancel</button><Button className="primary" busy={create.working} icon={<ArrowDownToLine size={15} />}>Import</Button></div>
      </form>
    </Modal>}
    {removing && <Modal title={`Remove ${removing.name}:${removing.tag}?`} close={() => setRemoving(undefined)}>
      <p>Its local versions are deleted. Published copies are not affected.</p>
      <ErrorMessage text={removal.error} />
      <div className="form-actions"><button onClick={() => setRemoving(undefined)}>Cancel</button><Button className="danger" busy={removal.working} icon={<Trash2 size={15} />} onClick={() => void removal.submit(async () => {
        await api(`/images/${removing.id}`, "DELETE");
        if (data) setData(data.filter(item => item.id !== removing.id));
        setRemoving(undefined);
        toast(`Removed ${removing.name}:${removing.tag}`);
        reload();
      })}>Remove</Button></div>
    </Modal>}
  </>;
}
