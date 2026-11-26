export type EventRecord = {
  event_id: string; timestamp: string; source_type: string; event_name: string;
  host_id: string | null; user_id: string | null; src_ip: string | null;
  dst_ip: string | null; protocol: string | null;
  features: Record<string, string | number | boolean | null>; labels: Record<string, string>;
};
export type Detection = {
  id: string; event_id: string; incident_id: string; detector: string; score: number;
  confidence: number | null; label: string; reason: string; model_version: string;
  rule_id?: string; evidence: string[];
};
export type Incident = {
  id: string; title: string; entity: string; first_seen: string; last_seen: string;
  status: string; assignee: string; severity: string; risk: number; event_count: number;
  components: Record<string, number>; uncertainty: string;
  notes: { text: string; actor: string; at: string }[];
};
export type IncidentDetail = Incident & { events: EventRecord[]; detections: Detection[] };
export type PageResult<T> = { items: T[]; total: number };
export type Overview = {
  event_count: number; active_incidents: number; critical_incidents: number; host_count: number;
  sources: Record<string, number>; protocols: Record<string, number>; severity: Record<string, number>;
  series: { time: string; events: number }[]; top_hosts: { host: string; count: number }[];
  demo: boolean; events_per_minute: number;
};
export type ModelStatus = {
  name: string; version: string | null; ready: boolean; reason: string | null;
  metrics: Record<string, unknown> | null; training?: Record<string, unknown> | null;
};
export type GraphNode = { id: string; kind: string; label: string; evidence: string[] };
export type GraphData = { nodes: GraphNode[]; edges: { source: string; target: string; evidence: string[] }[]; scope: string };
export type Explanation = {
  mode: string; model: string; prompt_version: string; uncertainty: string; questions: string[];
  claims: { text: string; event_ids: string[]; detection_id: string }[];
};
export type Audit = { id: string; at: string; action: string; actor: string; data: Record<string, unknown> };
export type ImportReport = {
  preview: boolean; valid: number; invalid: number; accepted?: number; duplicates?: string[];
  errors: { row: number; error: string }[]; sample: EventRecord[]; errors_truncated: boolean;
};
