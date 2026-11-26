import { useCallback, useEffect, useRef, useState } from "react";
import { api, errorMessage } from "./api";
import { Badge, Bars, Empty, JsonView, ThreatGraph, Trend } from "./components";
import { ModelMetrics } from "./ModelMetrics";
import type { Audit, Detection, EventRecord, Explanation, GraphData, ImportReport, Incident, IncidentDetail, ModelStatus, Overview, PageResult } from "./types";

const screens = ["Overview", "Live Events", "Threat Intelligence", "Incidents", "Threat Graph", "Network & Endpoint", "AI Investigation", "Response Center", "Model Lab", "Settings / Data"] as const;
type Screen = typeof screens[number];
const descriptions: Record<Screen, string> = {
  Overview: "A measured view of your security landscape.",
  "Live Events": "The signal beneath the surface. Every observation, traceable.",
  "Threat Intelligence": "Detector findings, confidence and the evidence behind them.",
  Incidents: "From individual signals to an investigation that matters.",
  "Threat Graph": "Follow the relationships. Keep the provenance.",
  "Network & Endpoint": "Understand the systems and conversations in your environment.",
  "AI Investigation": "Evidence first. Interpretation second. No invented telemetry.",
  "Response Center": "Deliberate action, with an explicit human in the loop.",
  "Model Lab": "Measured performance. Visible limitations. No fictional benchmarks.",
  "Settings / Data": "Your data stays local. You stay in control.",
};
const time = (value: string) => new Date(value).toLocaleString();
const emptyOverview: Overview = { event_count: 0, active_incidents: 0, critical_incidents: 0, host_count: 0, sources: {}, protocols: {}, severity: {}, series: [], top_hosts: [], demo: false, events_per_minute: 0 };

export default function App() {
  const [screen, setScreen] = useState<Screen>("Overview");
  const [hours, setHours] = useState(24);
  const [severity, setSeverity] = useState("");
  const [search, setSearch] = useState("");
  const [source, setSource] = useState("");
  const [page, setPage] = useState(1);
  const [overview, setOverview] = useState(emptyOverview);
  const [events, setEvents] = useState<PageResult<EventRecord>>({ items: [], total: 0 });
  const [incidents, setIncidents] = useState<PageResult<Incident>>({ items: [], total: 0 });
  const [alerts, setAlerts] = useState<PageResult<Detection>>({ items: [], total: 0 });
  const [models, setModels] = useState<ModelStatus[]>([]);
  const [graph, setGraph] = useState<GraphData>({ nodes: [], edges: [], scope: "" });
  const [audit, setAudit] = useState<Audit[]>([]);
  const [selected, setSelected] = useState<IncidentDetail | null>(null);
  const [selectedEvent, setSelectedEvent] = useState<EventRecord | null>(null);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [connected, setConnected] = useState(false);
  const [paused, setPaused] = useState(false);
  const [session, setSession] = useState("Connecting");
  const [note, setNote] = useState("");
  const [assignee, setAssignee] = useState("");
  const [explanation, setExplanation] = useState<Explanation | null>(null);
  const [action, setAction] = useState("isolate_host");
  const [preview, setPreview] = useState<{ required_confirmation: string; impact: string; target: string } | null>(null);
  const [confirmation, setConfirmation] = useState("");
  const [approved, setApproved] = useState(false);
  const [file, setFile] = useState<File | null>(null);
  const [mapping, setMapping] = useState("{}");
  const [importReport, setImportReport] = useState<ImportReport | null>(null);
  const [retention, setRetention] = useState(30);
  const [risk, setRisk] = useState({ detector_weight: 0.75, asset_weight: 0.15, correlation_weight: 0.1 });
  const loadVersion = useRef(0);
  const refreshTimer = useRef<ReturnType<typeof setTimeout> | null>(null);

  const load = useCallback(async () => {
    const version = ++loadVersion.current;
    const common = `hours=${hours}`;
    try {
      const [health, ov, ev, inc, al, mo, gr, au, st] = await Promise.all([
        api<{ session: string }>("/health"), api<Overview>(`/overview?${common}`),
        api<PageResult<EventRecord>>(`/events?${common}&page=${screen === "Live Events" ? page : 1}&q=${encodeURIComponent(search)}${source ? `&source=${source}` : ""}`),
        api<PageResult<Incident>>(`/incidents?${common}&page=${screen === "Incidents" ? page : 1}&q=${encodeURIComponent(search)}${severity ? `&severity=${severity}` : ""}`),
        api<PageResult<Detection>>(`/alerts?${common}&page=${screen === "Threat Intelligence" ? page : 1}${severity ? `&severity=${severity}` : ""}`),
        api<{ items: ModelStatus[] }>("/models/status"), api<GraphData>("/graph"),
        api<PageResult<Audit>>("/audit"), api<{ retention_days: number; risk: typeof risk }>("/settings"),
      ]);
      if (version !== loadVersion.current) return;
      setOverview(ov); setEvents(ev); setIncidents(inc); setAlerts(al); setModels(mo.items);
      setGraph(gr); setAudit(au.items); setSession(health.session); setRetention(st.retention_days); setRisk(st.risk);
      setError("");
    } catch (e) { if (version === loadVersion.current) setError(`Backend offline or unavailable. ${errorMessage(e)}`); }
    finally { if (version === loadVersion.current) setLoading(false); }
  }, [hours, search, source, severity, page, screen]);

  useEffect(() => { setLoading(true); const timer = setTimeout(() => { void load(); }, 180); return () => clearTimeout(timer); }, [load]);
  useEffect(() => {
    if (paused) { setConnected(false); return; }
    let disposed = false;
    let socket: WebSocket | null = null;
    let retry: ReturnType<typeof setTimeout>;
    function connect() {
      socket = new WebSocket(`${location.protocol === "https:" ? "wss:" : "ws:"}//${location.host}/api/stream`);
      socket.onopen = () => { setConnected(true); void load(); };
      socket.onmessage = message => {
        try {
          const value: { type: string } = JSON.parse(message.data);
          if (value.type === "ingest" && !refreshTimer.current) {
            refreshTimer.current = setTimeout(() => { refreshTimer.current = null; void load(); }, 300);
          }
        } catch (e) { setError(`Invalid stream update: ${errorMessage(e)}`); }
      };
      socket.onclose = () => { setConnected(false); if (!disposed) retry = setTimeout(connect, 3000); };
      socket.onerror = () => { setConnected(false); };
    }
    connect();
    return () => { disposed = true; clearTimeout(retry); if (refreshTimer.current) clearTimeout(refreshTimer.current); refreshTimer.current = null; socket?.close(); };
  }, [paused, load]);

  function navigate(next: Screen) { setScreen(next); setPage(1); setNotice(""); setError(""); }
  async function perform(task: () => Promise<void>) {
    setBusy(true); setError(""); setNotice("");
    try { await task(); } catch (e) { setError(errorMessage(e)); } finally { setBusy(false); }
  }
  async function openIncident(id: string) {
    await perform(async () => {
      const value = await api<IncidentDetail>(`/incidents/${encodeURIComponent(id)}`);
      setSelected(value); setAssignee(value.assignee); setExplanation(null);
      setPreview(null); setConfirmation(""); setApproved(false); setNote("");
    });
  }
  async function updateIncident(body: Record<string, string>) {
    if (!selected) return;
    await perform(async () => {
      const value = await api<IncidentDetail>(`/incidents/${selected.id}`, { method: "PATCH", body: JSON.stringify(body) });
      setSelected(value); if ("note" in body) setNote(""); setNotice("Incident updated."); await load();
    });
  }
  async function runImport(isPreview: boolean) {
    if (!file) return;
    await perform(async () => {
      const body = new FormData(); body.append("file", file); body.append("preview", String(isPreview)); body.append("mapping", mapping);
      const result = await api<ImportReport>("/events/import", { method: "POST", body });
      setImportReport(result);
      if (!isPreview) { setNotice(`${result.accepted ?? 0} events imported. ${result.invalid} invalid records excluded.`); await load(); }
    });
  }
  const selectedPanel = selected && <section className="panel incident-detail">
    <div className="section-head"><div><p className="eyebrow">INVESTIGATION FILE / {selected.id}</p><h2>{selected.title}</h2></div>
      <button onClick={() => setSelected(null)} aria-label="Close incident detail">Close</button></div>
    <div className="detail-meta"><Badge value={selected.severity} /><Badge value={selected.status} /><code>{selected.entity}</code><strong>Risk {selected.risk.toFixed(1)} / 100</strong></div>
    <p>{selected.uncertainty} Score reflects peak observed risk; no automatic time decay.</p>
    <Bars values={selected.components} />
    <div className="form-row"><label>Status<select value={selected.status} disabled={busy} onChange={e => { void updateIncident({ status: e.target.value }); }}>
      {["open", "acknowledged", "investigating", "closed"].map(s => <option key={s}>{s}</option>)}</select></label>
      <label>Assigned analyst<input value={assignee} maxLength={100} onChange={e => setAssignee(e.target.value)} /></label>
      <button disabled={busy} onClick={() => { void updateIncident({ assignee }); }}>Save assignment</button>
      <a className="button" href={`/api/incidents/${selected.id}/report`} download>Export sanitized report</a></div>
    <h3>Evidence timeline</h3>{selected.events.map(e => <button className="timeline" key={e.event_id} onClick={() => setSelectedEvent(e)}>
      <span>{time(e.timestamp)}</span><strong>{e.event_name}</strong><code>{e.event_id}</code></button>)}
    <h3>Analyst notes</h3>{selected.notes.length ? selected.notes.map((n, i) => <blockquote key={i}>{n.text}<footer>{n.actor} / {time(n.at)}</footer></blockquote>) : <p>No notes yet.</p>}
    <div className="form-row"><label className="grow">Add note<textarea value={note} maxLength={2000} onChange={e => setNote(e.target.value)} /></label>
      <button disabled={busy || !note.trim()} onClick={() => { void updateIncident({ note }); }}>Add note</button></div>
  </section>;

  const incidentTable = <>{!incidents.items.length ? <Empty text="Try another time range or severity, or import telemetry." /> :
    <div className="table-scroll"><table><thead><tr><th>Incident / evidence</th><th>Entity</th><th>Severity</th><th>Status</th><th>Risk</th><th>Last seen</th></tr></thead><tbody>
      {incidents.items.map(i => <tr key={i.id}><td><button className="text-button" onClick={() => { void openIncident(i.id); }}>{i.title}</button><small>{i.event_count} event{i.event_count === 1 ? "" : "s"} / {i.id}</small></td>
        <td><code>{i.entity}</code></td><td><Badge value={i.severity} /></td><td><Badge value={i.status} /></td><td className="risk-score">{i.risk.toFixed(0)}</td><td>{time(i.last_seen)}</td></tr>)}
    </tbody></table></div>}</>;

  return <div className="app-shell">
    <aside className="sidebar"><a className="brand" href="#" onClick={e => { e.preventDefault(); navigate("Overview"); }}><span className="brand-mark">A</span><span>AEGISCLOUD<small>INTELLIGENCE SYSTEMS</small></span></a>
      <div className="workspace"><span className="status-dot" /> LOCAL WORKSPACE <small>Evidence over assumption.</small></div>
      <nav aria-label="Main navigation">{screens.map((s, i) => <button key={s} aria-current={screen === s ? "page" : undefined} onClick={() => navigate(s)}><span className="nav-index">{String(i + 1).padStart(2, "0")}</span>{s}{s === "Incidents" && <span className="nav-count">{overview.active_incidents}</span>}</button>)}</nav>
      <div className="sidebar-bottom"><span className="badge simulation">SIMULATION ONLY</span><p>No autonomous containment.<br />No external telemetry services.</p><div className="analyst"><span>LA</span><div>Local analyst<small>Single-device session</small></div></div></div>
    </aside>
    <div className="main-shell"><header className="topbar"><span className="breadcrumb">WORKSPACE <span>/</span> {screen.toUpperCase()}</span>
      <div className="top-tools"><label className="search-label"><span className="sr-only">Global search</span><input placeholder="Search events & incidents..." value={search} onChange={e => { setSearch(e.target.value); setPage(1); }} /></label>
        <span className={`connection ${connected ? "online" : ""}`}><i />{paused ? "Stream paused" : connected ? "Stream live" : "Reconnecting"}</span></div></header>
      <main id="main"><div className="page-heading"><div><p className="eyebrow">AEGISCLOUD AI / OPERATIONS DESK</p><h1>{screen === "Overview" ? "Mission control." : `${screen}.`}</h1><p>{descriptions[screen]}</p></div>
        <div className="heading-actions"><label>Time range<select value={hours} onChange={e => { setHours(Number(e.target.value)); setPage(1); }}><option value={1}>Last hour</option><option value={8}>Last 8 hours</option><option value={24}>Last 24 hours</option><option value={168}>Last 7 days</option><option value={8760}>Last year</option></select></label>
          <label>Incident severity<select value={severity} onChange={e => { setSeverity(e.target.value); setPage(1); }}><option value="">All severities</option>{["critical", "high", "medium", "low"].map(s => <option key={s}>{s}</option>)}</select></label>
          <button onClick={() => { void load(); }} disabled={busy}>Refresh</button></div></div>
        <div className="data-banner"><span>{overview.demo ? "SYNTHETIC DEMO DATA PRESENT" : "LOCAL TELEMETRY"}</span><span>Rules active · optional models reported separately · {session}</span></div>
        {error && <div role="alert" className="error">{error}<button onClick={() => { void load(); }}>Retry connection</button></div>}
        {notice && <div role="status" className="notice">{notice}</div>}
        {loading && <div role="status" className="loading">Retrieving local evidence...</div>}

        {screen === "Overview" && <><div className="metrics">
          {[["Observed events", overview.event_count, `${overview.events_per_minute} events / min in range`], ["Active incidents", overview.active_incidents, "Awaiting analyst disposition"], ["Critical signals", overview.critical_incidents, "Prioritize corroboration"], ["Observed hosts", overview.host_count, "Distinct telemetry entities"]].map(([label, value, caption], i) =>
            <section key={String(label)} className={`metric metric-${i}`}><p>{label}</p><strong>{Number(value).toLocaleString()}</strong><small>{caption}</small></section>)}</div>
          <div className="grid-two"><section className="panel"><div className="section-head"><div><p className="eyebrow">SIGNAL VOLUME</p><h2>Telemetry, in perspective.</h2></div><Badge value="UTC / hourly" /></div><Trend points={overview.series} /></section>
            <section className="panel"><p className="eyebrow">DETECTION COVERAGE</p><h2>Know your blind spots.</h2><div className="model-summary">{models.map(m => <div key={m.name}><span>{m.name}</span><Badge value={m.ready ? "ready" : "unavailable"} /></div>)}</div><button className="text-button" onClick={() => navigate("Model Lab")}>Inspect detector health →</button></section></div>
          <section className="panel"><div className="section-head"><div><p className="eyebrow">PRIORITY QUEUE</p><h2>Investigations in focus.</h2></div><button onClick={() => navigate("Incidents")}>All incidents →</button></div>{incidentTable}</section>
          <div className="grid-two"><section className="panel"><h2>Sources of evidence.</h2><Bars values={overview.sources} /></section><section className="panel"><h2>Incident distribution.</h2><Bars values={overview.severity} /></section></div>{selectedPanel}
        </>}
        {screen === "Live Events" && <section className="panel"><div className="section-head"><div><p className="eyebrow">EVENT LEDGER</p><h2>Observe. Filter. Inspect.</h2></div><div className="form-row"><label>Source<select value={source} onChange={e => { setSource(e.target.value); setPage(1); }}><option value="">All sources</option>{["network", "auth", "endpoint", "system"].map(s => <option key={s}>{s}</option>)}</select></label><button onClick={() => setPaused(!paused)}>{paused ? "Resume stream" : "Pause stream"}</button></div></div>
          <p>Search matches event ID, event name, host, user and normalized metadata. Pausing stops live updates, not ingestion.</p>
          {!events.items.length ? <Empty /> : <div className="table-scroll"><table><thead><tr><th>Time</th><th>Observation</th><th>Source</th><th>Host</th><th>Route</th><th>Provenance</th></tr></thead><tbody>{events.items.map(e =>
            <tr key={e.event_id}><td>{time(e.timestamp)}</td><td><button className="text-button" onClick={() => setSelectedEvent(e)}>{e.event_name}</button></td><td><Badge value={e.source_type} /></td><td><code>{e.host_id ?? "—"}</code></td><td><code>{e.src_ip ?? "—"} → {e.dst_ip ?? "—"}</code></td><td><Badge value={e.labels.origin ?? "imported"} /></td></tr>)}</tbody></table></div>}
        </section>}
        {screen === "Threat Intelligence" && <section className="panel"><p className="eyebrow">DETECTION REGISTER</p><h2>Every finding has a reason.</h2><p>Severity filter uses the correlated incident severity. Numeric scores are not calibrated attack probabilities.</p>
          {!alerts.items.length ? <Empty /> : <div className="finding-grid">{alerts.items.map(a => <article className="finding" key={a.id}><div className="section-head"><Badge value={a.detector} /><strong>{a.score.toFixed(1)} / 100</strong></div><h3>{a.label}</h3><p>{a.reason}</p><code>{a.event_id}</code><small>Version {a.model_version} · {a.confidence === null ? "Deterministic / uncalibrated" : `Confidence ${(a.confidence * 100).toFixed(1)}%`}</small><button onClick={() => { void openIncident(a.incident_id); }}>Open investigation</button></article>)}</div>}{selectedPanel}</section>}
        {screen === "Incidents" && <><section className="panel"><div className="section-head"><h2>The investigation queue.</h2><span>{incidents.total} in selected scope</span></div>{incidentTable}</section>{selectedPanel}</>}
        {screen === "Threat Graph" && <section className="panel dark-panel"><p className="eyebrow">LIVING THREAT GRAPH</p><h2>Connections, not coincidences.</h2><p>Graph scope is the latest 500 events across all time, independent of dashboard time filters.</p><ThreatGraph data={graph} /></section>}
        {screen === "Network & Endpoint" && <><div className="grid-two"><section className="panel"><h2>Protocol distribution.</h2><Bars values={overview.protocols} /></section><section className="panel"><h2>Most observed hosts.</h2><Bars values={Object.fromEntries(overview.top_hosts.map(h => [h.host, h.count]))} /></section></div>
          <section className="panel"><h2>Endpoint & system activity.</h2><p>Showing matching records from the latest 50 filtered observations. Use Live Events for full pagination.</p>{events.items.filter(e => ["endpoint", "system"].includes(e.source_type)).map(e => <button className="timeline" key={e.event_id} onClick={() => setSelectedEvent(e)}><code>{e.host_id}</code><strong>{e.features.process_name ?? e.event_name}</strong><span>{time(e.timestamp)}</span></button>)}</section></>}
        {(screen === "AI Investigation" || screen === "Response Center") && <><section className="panel"><p className="eyebrow">SELECT AN INVESTIGATION</p><div className="form-row"><label className="grow">Incident<select value={selected?.id ?? ""} onChange={e => { if (e.target.value) void openIncident(e.target.value); }}><option value="">Choose an incident</option>{incidents.items.map(i => <option key={i.id} value={i.id}>{i.title} / {i.entity} / {i.id}</option>)}</select></label><span>Latest {incidents.items.length} matching incidents</span></div></section>
          {selected ? <section className="panel"><Badge value={selected.severity} /><h2>{selected.title}</h2>
            {screen === "AI Investigation" ? <><p>Local deterministic summary; no LLM is running. Statements cite stored detector findings. Questions are investigation prompts, not findings.</p>
              <button className="primary" disabled={busy} onClick={() => { void perform(async () => { setExplanation(await api<Explanation>(`/investigations/${selected.id}/explain`, { method: "POST" })); }); }}>Build evidence summary</button>
              {explanation && <div className="explanation"><p className="eyebrow">{explanation.model} / {explanation.prompt_version}</p>{explanation.claims.map(c => <blockquote key={c.detection_id}>{c.text}<footer>{c.event_ids.map(id => <code key={id}>{id} </code>)}</footer></blockquote>)}<p className="warning">{explanation.uncertainty}</p><h3>Investigation questions</h3><ul>{explanation.questions.map(q => <li key={q}>{q}</li>)}</ul></div>}</> :
              <><p className="warning">SIMULATION ONLY. This release has no live containment adapter.</p><label>Recommended action<select value={action} onChange={e => { setAction(e.target.value); setPreview(null); setApproved(false); setConfirmation(""); }}>{["isolate_host", "block_source", "disable_account"].map(a => <option key={a} value={a}>{a.replaceAll("_", " ")}</option>)}</select></label>
                <button disabled={busy} onClick={() => { void perform(async () => { setPreview(await api("/responses/preview", { method: "POST", body: JSON.stringify({ incident_id: selected.id, action }) })); }); }}>Preview dry run</button>
                {preview && <div className="response-preview"><h3>Target: {preview.target}</h3><p>{preview.impact}</p><label>Type {preview.required_confirmation}<input value={confirmation} onChange={e => setConfirmation(e.target.value)} /></label>
                  <label className="checkbox"><input type="checkbox" checked={approved} onChange={e => setApproved(e.target.checked)} />I authorize this simulation as local analyst.</label>
                  <button className="primary" disabled={busy || !approved || confirmation !== preview.required_confirmation} onClick={() => { void perform(async () => {
                    await api("/responses/execute", { method: "POST", body: JSON.stringify({ incident_id: selected.id, action, adapter: "simulation", approved, confirmation }) });
                    setNotice("Simulation recorded. No real action was performed."); setPreview(null); setConfirmation(""); setApproved(false); await load();
                  }); }}>Run approved simulation</button></div>}</>}
          </section> : <Empty text="Select an incident to begin." />}
          {screen === "Response Center" && <section className="panel"><h2>Operator audit trail.</h2>{audit.filter(a => a.action.startsWith("response.")).map(a => <div className="timeline" key={a.id}><span>{time(a.at)}</span><strong>{a.action}</strong><code>{a.actor}</code></div>)}</section>}</>}
        {screen === "Model Lab" && <><div className="model-grid">{models.map(m => <section className="panel" key={m.name}><div className="section-head"><h2>{m.name}</h2><Badge value={m.ready ? "ready" : "unavailable"} /></div><code>{m.version ?? "No deployed version"}</code><p>{m.reason ?? "Available for local inference."}</p>{m.metrics ? <><h3>Measured evaluation</h3><ModelMetrics metrics={m.metrics} /><JsonView value={m.training} /></> : <p className="muted">No measured evaluation loaded. Confusion matrix, PR curve and drift cannot be displayed without a compatible experiment bundle.</p>}</section>)}</div><section className="panel"><h2>Research integrity.</h2><p>Train on user-provided CSE-CIC-IDS2018 files using the bundled notebook. No raw dataset, trained weights or claimed real-world accuracy is bundled. Synthetic test metrics are software checks, not research results.</p></section></>}
        {screen === "Settings / Data" && <><div className="grid-two"><section className="panel"><p className="eyebrow">DATA WORKBENCH</p><h2>Bring your evidence.</h2><p>UTF-8 CSV or JSONL · 5 MiB request · 5,000 rows. Preview first. Invalid rows are reported and excluded on import.</p>
          <label>Dataset file<input type="file" accept=".csv,.jsonl" onChange={e => { setFile(e.target.files?.[0] ?? null); setImportReport(null); }} /></label>
          <label>Column mapping (JSON: source → normalized field)<textarea value={mapping} onChange={e => { setMapping(e.target.value); setImportReport(null); }} /></label>
          <div className="form-row"><button disabled={busy || !file} onClick={() => { void runImport(true); }}>Preview import</button>
            <button className="primary" disabled={busy || !file || !importReport?.preview || !importReport.valid} onClick={() => { void runImport(false); }}>Import valid records</button></div>
          {importReport && <><p>{importReport.valid} valid · {importReport.invalid} invalid</p><JsonView value={importReport} /></>}
        </section><section className="panel"><p className="eyebrow">LOCAL OPERATIONS</p><h2>A considered default.</h2><p>Single-device local session. Ports bind to loopback only. No account or API key required.</p><button disabled={busy} onClick={() => { void perform(async () => { const result = await api<{ accepted: number }>("/demo/seed", { method: "POST" }); setNotice(`${result.accepted} synthetic demo events added. Existing IDs are preserved.`); await load(); }); }}>Load synthetic demo</button>
          <label>Retention days<input type="number" min={1} max={365} value={retention} onChange={e => setRetention(Number(e.target.value))} /></label>
          <div className="form-row"><button disabled={busy} onClick={() => { void perform(async () => { await api("/settings", { method: "PATCH", body: JSON.stringify({ retention_days: retention }) }); setNotice("Retention saved. Apply explicitly to remove expired uncorrelated telemetry."); }); }}>Save retention</button>
            <button disabled={busy} onClick={() => { if (window.confirm("Remove expired uncorrelated events? Incident evidence and audit logs will be preserved.")) void perform(async () => { const r = await api<{ removed: number }>("/settings/retention?confirm=DELETE_EXPIRED", { method: "POST" }); setNotice(`${r.removed} expired events removed.`); await load(); }); }}>Apply retention</button></div>
          <p>Incident evidence and audit logs are retained. The app never silently deletes evidence.</p><h3>Risk weights</h3><p>Must sum to 1. Changes affect new detections only.</p>
          {(["detector_weight", "asset_weight", "correlation_weight"] as const).map(k => <label key={k}>{k.replaceAll("_", " ")}<input type="number" min={0} max={1} step={0.05} value={risk[k]} onChange={e => setRisk({ ...risk, [k]: Number(e.target.value) })} /></label>)}
          <button disabled={busy} onClick={() => { void perform(async () => { await api("/settings/risk", { method: "PATCH", body: JSON.stringify(risk) }); setNotice("Risk weights saved for future detections."); }); }}>Save risk weights</button></section></div>
          <section className="panel"><h2>Audit ledger.</h2><p>Latest 50 entries; full paginated ledger available at /api/audit.</p>{audit.map(a => <div className="timeline" key={a.id}><span>{time(a.at)}</span><strong>{a.action}</strong><code>{a.actor}</code></div>)}</section></>}
        {["Live Events", "Incidents", "Threat Intelligence"].includes(screen) && <div className="pagination"><button disabled={page === 1} onClick={() => setPage(page - 1)}>Previous</button><span>Page {page} / {Math.max(1, Math.ceil((screen === "Live Events" ? events.total : screen === "Incidents" ? incidents.total : alerts.total) / 50))}</span><button disabled={page * 50 >= (screen === "Live Events" ? events.total : screen === "Incidents" ? incidents.total : alerts.total)} onClick={() => setPage(page + 1)}>Next</button></div>}
        <footer className="page-footer"><span>AEGISCLOUD AI · RESEARCH PROTOTYPE</span><span>Risk is a signal, not a verdict. / Local-first by design.</span></footer>
      </main>
    </div>
    {selectedEvent && <div className="drawer-backdrop" onClick={() => setSelectedEvent(null)}><section className="drawer" role="dialog" aria-modal="true" aria-label="Event details" tabIndex={-1}
      ref={node => { node?.focus(); }} onKeyDown={e => {
        if (e.key === "Escape") setSelectedEvent(null);
        if (e.key === "Tab") { e.preventDefault(); e.currentTarget.querySelector<HTMLButtonElement>("button")?.focus(); }
      }} onClick={e => e.stopPropagation()}><div className="section-head"><h2>Evidence record.</h2><button onClick={() => setSelectedEvent(null)}>Close event</button></div><Badge value={selectedEvent.source_type} /><JsonView value={selectedEvent} /></section></div>}
  </div>;
}
