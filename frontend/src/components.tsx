import { useState } from "react";
import type { GraphData, GraphNode } from "./types";

export function Badge({ value }: { value: string }) {
  return <span className={`badge ${value.toLowerCase().replaceAll(" ", "-")}`}>{value.replaceAll("_", " ")}</span>;
}

export function Empty({ text = "No records match this view." }: { text?: string }) {
  return <div className="empty"><span aria-hidden="true">/</span><h3>Nothing to investigate here.</h3><p>{text}</p></div>;
}

export function JsonView({ value }: { value: unknown }) {
  return <pre className="json">{JSON.stringify(value, null, 2)}</pre>;
}

export function Bars({ values }: { values: Record<string, number> }) {
  const max = Math.max(...Object.values(values), 1);
  return <div className="bars">{Object.entries(values).map(([label, count]) =>
    <div key={label} className="bar-row"><span>{label}</span><div className="track"><div style={{ width: `${count / max * 100}%` }} /></div><strong>{count}</strong></div>)}</div>;
}

export function Trend({ points }: { points: { time: string; events: number }[] }) {
  if (!points.length) return <Empty />;
  const max = Math.max(...points.map(p => p.events), 1);
  return <div className="trend" role="img" aria-label="Hourly ingested event counts">
    {points.map(p => <div key={p.time} className="trend-col"><strong>{p.events}</strong>
      <div style={{ height: `${p.events / max * 130}px` }} title={`${p.time}: ${p.events} events`} />
      <span>{new Date(p.time).getUTCHours().toString().padStart(2, "0")}</span></div>)}
  </div>;
}

const colors: Record<string, string> = { host: "#D8D2C6", user: "#D4A64A", ip: "#C85C43", process: "#a9b79b", resource: "#dba58e", event: "#eee" };

export function ThreatGraph({ data }: { data: GraphData }) {
  const [kind, setKind] = useState("all");
  const [selected, setSelected] = useState<GraphNode | null>(null);
  const nodes = data.nodes.filter(n => kind === "all" || n.kind === kind);
  const locations = new Map(nodes.map((n, i) => {
    const angle = i * Math.PI * 2 / Math.max(nodes.length, 1);
    const r = n.kind === "host" ? 100 : 225;
    return [n.id, { x: 360 + Math.cos(angle) * r, y: 280 + Math.sin(angle) * r }];
  }));
  return <div className="graph-layout"><div><div className="graph-controls"><label>Entity type <select value={kind} onChange={e => setKind(e.target.value)}>
    {["all", "host", "ip", "user", "process", "resource", "event"].map(k => <option key={k}>{k}</option>)}
  </select></label><span>{nodes.length} nodes / {data.edges.length} total edges</span></div>
    {!nodes.length ? <Empty /> : <svg className="graph" viewBox="0 0 720 560" aria-label="Threat entity relationships">
      {data.edges.map(e => { const a = locations.get(e.source), b = locations.get(e.target); return a && b ?
        <line key={`${e.source}-${e.target}`} x1={a.x} y1={a.y} x2={b.x} y2={b.y} stroke="#66735B" strokeOpacity=".5"><title>{e.evidence.join(", ")}</title></line> : null; })}
      {nodes.map(n => { const p = locations.get(n.id)!; return <g key={n.id} role="button" tabIndex={0} aria-label={`Inspect ${n.label}`} onClick={() => setSelected(n)}
        onKeyDown={e => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); setSelected(n); } }}>
        <circle cx={p.x} cy={p.y} r={n.kind === "host" ? 10 : 6} fill={colors[n.kind] || "#ddd"} stroke={selected?.id === n.id ? "#fff" : "#111412"} strokeWidth="3" />
        <text x={p.x + 12} y={p.y + 4} fill="#D8D2C6" fontSize="9">{n.label.slice(0, 22)}</text><title>{n.kind}: {n.label}</title>
      </g>; })}
    </svg>}<div className="legend">{Object.entries(colors).map(([k, c]) => <span key={k}><i style={{ background: c }} />{k}</span>)}</div></div>
    <aside className="graph-detail"><p className="eyebrow">ENTITY PROVENANCE</p>{selected ? <><h3>{selected.label}</h3><Badge value={selected.kind} /><p>Observed in {selected.evidence.length} events</p>
      <div className="evidence-list">{selected.evidence.map(id => <code key={id}>{id}</code>)}</div></> : <p>Select a node with your mouse or keyboard to inspect its evidence.</p>}<small>{data.scope}</small></aside>
  </div>;
}
