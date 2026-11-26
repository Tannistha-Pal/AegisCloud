# Architecture and API

## Data path

```text
React views -> /api Vite proxy -> FastAPI routes
  -> Pydantic normalized event schema
  -> ingestion service -> SQLAlchemy repository/session -> SQLite
  -> rules + available trusted RF / Isolation Forest / GRU adapters
  -> bounded entity/time correlation -> persisted incidents and findings
  -> explicit heuristic risk components
  -> NetworkX projection with event provenance
  -> per-client bounded WebSocket queue -> REST-resynced views
```

`schemas.py` owns input validation. `repository.py` owns query/pagination,
incident projection and audit insertion. `services.py` owns parsing/detection
orchestration/correlation/risk/graph/explanation. API handlers coordinate transactions
and return stable validation, not-found, conflict or approval-denied errors.
SQLAlchemy models and the initial Alembic revision define persistence.
Incidents, notes, findings, response simulations, settings and audit entries survive
restart. Graph entities/edges and model-artifact health are derived from persisted
telemetry and filesystem manifests rather than independently mutable duplicate tables.

SQLite is the only supported engine in this release. SQLAlchemy separates persistence
from business logic, but PostgreSQL requires an explicit future migration/connection
adapter; changing the URL alone is not advertised as supported.

## Routes

Interactive request/response schemas: http://127.0.0.1:8000/docs while running.

| Method / route | Contract |
| --- | --- |
| GET `/api/health` | database readiness, local session, model statuses, disabled live responses |
| GET `/api/overview?hours=24` | actual telemetry counts, hourly UTC trend, sources, protocols, hosts |
| POST `/api/events/ingest` | `{events:[normalizedEvent]}`, max 1,000, idempotent IDs, explicit model warnings |
| POST `/api/events/import` | multipart `file`, `preview=true`, `mapping={}`; 5 MiB request, max 5,000 rows |
| GET `/api/events` | `q`, `source`, `hours`, `page`, `size`; max page size 200 |
| GET `/api/alerts` | `severity` (incident severity), `hours`, `page`, `size` |
| GET `/api/incidents` | `q`, `severity`, `hours`, `page`, `size` |
| GET `/api/incidents/{id}` | metadata, notes, evidence timeline, detector outputs and risk components |
| PATCH `/api/incidents/{id}` | `status`, `assignee`, optional `note`; audit entry |
| GET `/api/incidents/{id}/report` | sanitized downloadable JSON; audit entry |
| GET `/api/graph?incident_id=...` | latest 500 event projection or selected incident evidence |
| GET `/api/models/status` | readiness/version/reason and real artifact evaluation, if available |
| POST `/api/investigations/{id}/explain` | deterministic detector-grounded claims with event IDs and uncertainty |
| POST `/api/responses/preview` | `incident_id`, allowlisted `action`; exact confirmation text and simulated impact |
| POST `/api/responses/execute` | same body + `approved=true`, exact `confirmation`, adapter=`simulation` only |
| GET `/api/audit` | paginated actor/action/time/metadata |
| GET, PATCH `/api/settings` | retention read/write; no silent deletion |
| PATCH `/api/settings/risk` | nonnegative detector/asset/correlation weights summing to one |
| POST `/api/settings/retention?confirm=DELETE_EXPIRED` | explicitly remove expired non-evidence events |
| POST `/api/demo/seed` | idempotently load 240 tagged synthetic observations |
| WS `/api/stream` | connected, ingest and heartbeat messages; overflow indicates `resync_required` |

Timestamps require UTC offset, normalized to UTC. The source schema allows missing
optional entity fields and bounded extensible scalar features. Uploaded raw payloads
are not kept. `event_id` permits letters, numbers, underscores, dots and hyphens only.

## Correlation and risk

Findings attach to an existing nonclosed incident sharing the primary entity when
its interval is within 30 minutes. Entity priority is host -> source IP -> user ->
event ID. Out-of-order ingestion can extend an incident interval. Separate preexisting
incidents are not retrospectively merged into campaigns.

Risk uses only the maximum available detector score (not their sum), weighted asset
criticality in [0,1] and a bounded distinct-trigger-event count. Default contribution:

```text
0.75 * strongest detector score
+ 0.15 * 100 * asset criticality
+ 0.10 * 100 * min(trigger event count / 5, 1)
```

Severity boundaries: Low <40, Medium 40-64.99, High 65-84.99, Critical >=85.
The incident keeps its peak observed score and the matching component snapshot.
Uncertainty is displayed. Scores are not calibrated probabilities; no automatic
recency decay is applied.

## Model contract

RF/Isolation Forest bundles:

```text
<artifact-root>/<detector>/
  manifest.json: contract_version="1", detector, version, artifact,
                 sha256, ordered feature_columns, label_classes,
                 training metadata, measured metrics
  model.joblib: fitted model + fitted preprocessor + feature_columns
                + label_encoder (RF)
                + validation-derived threshold / training score_bounds (IF)
```

The backend rejects unsupported versions, unsafe relative paths, checksum/schema
mismatches, missing features and incompatible scikit-learn versions. It does not
retrain at runtime. Pickle/joblib deserialization is disabled by default and requires
explicit operator trust; integrity is not authenticity.

GRU exports safe `weights.pt` state dict plus a separately checksummed trusted
preprocessor, input/hidden widths and sequence length. Loading requires optional
PyTorch. It predicts from a chronological persisted same-host event window and cites
all window evidence. Retention and incident reports preserve contextual evidence.
Online grouping must be consistent with training; this adapter is not a packet capture
agent or an automatic real-time endpoint collector.

Optional QLoRA exports offline adapters/evaluation only. Runtime investigations are
deterministic summaries, so there is no misleading remote LLM call or fallback claim.

## Local safeguards and scope

- Loopback binding; explicit host/origin restrictions and cross-site request rejection.
- No wildcard CORS and no browser cookie/password session masquerading as production auth.
- Upload limits checked before unbounded parsing; strict schemas, parameterized ORM,
  no uploaded file execution, fixed safe artifact paths.
- React escapes rendered text; no unsafe HTML rendering.
- Local response adapter is simulation-only. Approval and exact confirmation are
  required even for simulations; denied and accepted requests are audited.
- Retention never silently removes incident evidence or audit history.
- Local trusted programs can still call the API: this is a single-device prototype,
  not a boundary against malicious local processes or other OS accounts.
- CSV/JSONL feature mapping, timestamp quality, privacy review and artifact trust
  remain operator responsibilities.
