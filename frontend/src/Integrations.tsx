import { useState, type ReactNode } from "react";
import { CircleCheck, OctagonX, Plus, PlugZap, Trash2 } from "lucide-react";
import { api, useResource, type AISettings, type Registry } from "./api";
import { Button, ErrorMessage, formData, Modal, useSubmit, useToast } from "./ui";

function Section({ title, children, action }: { title: string; children: ReactNode; action?: ReactNode }) {
  return <section className="setting-group"><div className="setting-title"><h2>{title}</h2>{action}</div><div className="setting-rows">{children}</div></section>;
}

type TestResult = { ok: true; model: string; latency_ms: number } | { ok: false; message: string };

export function Integrations() {
  const { data, error, setData } = useResource<AISettings>("/ai");
  const [key, setKey] = useState("");
  const [result, setResult] = useState<TestResult>();
  const save = useSubmit();
  const testing = useSubmit();
  const toast = useToast();

  const test = () => void testing.submit(async () => {
    setResult(undefined);
    try {
      const response = await api<{ model: string; latency_ms: number }>("/ai/test", "POST", { key: key.trim() || null });
      setResult({ ok: true, ...response });
    } catch (failure) {
      setResult({ ok: false, message: failure instanceof Error ? failure.message : String(failure) });
    }
  });
  const store = (value: string, message: string) => void save.submit(async () => {
    setData(await api<AISettings>("/ai", "PUT", { key: value }));
    setKey("");
    setResult(undefined);
    toast(message);
  });

  return <>
    <div className="page-head"><h1>Integrations</h1></div>
    <ErrorMessage text={error} />
    <div className="settings-stack">
    {data && <Section title="Google" action={<span className={`status ${data.connected ? "success" : ""}`}><i />{data.connected ? "Connected" : "Not connected"}</span>}>
      <div className="setting-row">
        <span><strong>Gemini</strong><small>{data.model} · suggests fixes for what patching can't remove</small></span>
      </div>
      <form className="setting-row" onSubmit={event => { event.preventDefault(); if (key.trim()) store(key.trim(), "Google connected"); }}>
        <span><strong>API key</strong><small>{data.from_env ? "Set by GEMINI_API_KEY" : data.key_hint ? `Saved ${data.key_hint}` : "From Google AI Studio"}</small></span>
        <div className="inline wrap">
          {!data.from_env && <input type="password" value={key} onChange={event => { setKey(event.target.value); setResult(undefined); }} aria-label="Google API key"
            placeholder={data.key_hint ? "Replace key" : "Paste key"} autoComplete="off" spellCheck={false} />}
          <Button type="button" busy={testing.working} disabled={!key.trim() && !data.connected} icon={<PlugZap size={14} />} onClick={test}>Test connection</Button>
          {!data.from_env && key.trim() && <Button className="primary" busy={save.working}>Save</Button>}
        </div>
      </form>
      {result && <div className={`setting-row test-result ${result.ok ? "success" : "failed"}`} role="status">
        {result.ok ? <><CircleCheck size={15} /> Connected to {result.model} in {result.latency_ms} ms</> : <><OctagonX size={15} /> {result.message}</>}
      </div>}
      {data.connected && !data.from_env && <div className="setting-row">
        <span><small>CIF sends the image name, OS, entrypoint and remaining CVE IDs. Never credentials or image contents.</small></span>
        <button className="ghost danger-text" onClick={() => store("", "Google disconnected")}>Disconnect</button>
      </div>}
      <ErrorMessage text={save.error} />
    </Section>}
    <Registries />
    </div>
  </>;
}

function Registries() {
  const { data, error, setData } = useResource<Registry[]>("/registries");
  const [open, setOpen] = useState(false);
  const [remove, setRemove] = useState<Registry>();
  const [kind, setKind] = useState("OCI");
  const regions = useResource<{ host: string; label: string }[]>("/sources");
  const operation = useSubmit();
  const toast = useToast();
  const icrRegions = regions.data?.filter(item => item.host.endsWith("icr.io")) ?? [];
  return <Section title="Registries" action={<button className="ghost" onClick={() => { operation.clear(); setOpen(true); }}><Plus size={14} /> Add</button>}>
    <ErrorMessage text={error} />
    {data?.length === 0 && <div className="setting-row muted">Add a registry to publish images to.</div>}
    {data?.map(item => <div className="setting-row" key={item.id}>
      <span><strong>{item.name}</strong><small><code>{item.host}</code>{item.kind === "ICR" ? " · IBM Cloud" : item.username ? ` · ${item.username}` : ""}{item.kind === "Nexus" ? " · Nexus" : ""}</small></span>
      <button className="icon-button quiet" aria-label={`Remove ${item.name}`} onClick={() => { operation.clear(); setRemove(item); }}><Trash2 size={15} /></button>
    </div>)}
    {open && <Modal title="Add registry" close={() => { setOpen(false); setKind("OCI"); }}><form onSubmit={event => {
      const payload = formData(event);
      void operation.submit(async () => {
        const record = await api<Registry>("/registries", "POST", payload);
        setData([record, ...(data ?? [])]);
        setOpen(false);
        setKind("OCI");
        toast(`Added ${record.name}`);
      });
    }}>
      <label>Type<select name="kind" value={kind} onChange={event => setKind(event.target.value)}>
        <option value="OCI">OCI registry</option><option value="Nexus">Sonatype Nexus</option><option value="ICR">IBM Cloud Container Registry</option>
      </select></label>
      <label>Name<input autoFocus name="name" required placeholder={kind === "ICR" ? "IBM Cloud" : "Production"} /></label>
      {kind === "ICR" ? <>
        <label>Region<select name="host" required>{icrRegions.map(item => <option key={item.host} value={item.host}>{item.label.split(" · ")[1]} · {item.host}</option>)}</select></label>
        <small>When publishing, enter an IBM Cloud API key. CIF signs in as <code>iamapikey</code> and never stores the key.</small>
      </> : <>
        <label>Host<input name="host" required placeholder="registry.example.com:5000" spellCheck={false} autoCapitalize="none" /></label>
        <label>Username<input name="username" placeholder="Optional" autoComplete="off" /></label>
      </>}
      <ErrorMessage text={operation.error} />
      <div className="form-actions"><button type="button" onClick={() => setOpen(false)}>Cancel</button><Button className="primary" busy={operation.working}>Add</Button></div>
    </form></Modal>}
    {remove && <Modal title={`Remove ${remove.name}?`} close={() => setRemove(undefined)}>
      <p>Images already pushed there are not affected.</p>
      <ErrorMessage text={operation.error} />
      <div className="form-actions"><button onClick={() => setRemove(undefined)}>Cancel</button><Button className="danger" busy={operation.working} icon={<Trash2 size={15} />} onClick={() => void operation.submit(async () => {
        await api(`/registries/${remove.id}`, "DELETE");
        setData((data ?? []).filter(item => item.id !== remove.id));
        setRemove(undefined);
        toast(`Removed ${remove.name}`);
      })}>Remove</Button></div>
    </Modal>}
  </Section>;
}
