# AegisCloud AI

Local-first network and endpoint security-intelligence **research prototype**.
React + TypeScript + Vite, FastAPI, SQLite/SQLAlchemy, Alembic and NetworkX.
No cloud account, API key, trained model or external inference service is required.

## Start

Prerequisites: **Python 3.12** (3.13 supported by launcher, not tested here),
**Node.js 22.12+** and npm. Windows validation used Python 3.12.10 / Node 24.20.0.
First setup requires internet to install locked packages; subsequent unchanged
launches reuse installed dependencies. Application operation and bundled fonts are local.

Extract the ZIP, open a terminal in `aegiscloud-ai`, then:

```powershell
# Windows PowerShell
.\start_windows.ps1
```

```bash
# macOS / Linux (provided, not execution-tested on this Windows machine)
bash start_unix.sh
```

Open **http://127.0.0.1:5173**. The launcher prints both URLs and keeps logs visible.
Press **Ctrl+C** in that terminal to stop both services. Do not close only the browser.
It checks prerequisites/ports, creates `.venv`, installs the backend lockfile and
`npm ci`, automatically migrates SQLite and seeds 240 synthetic demo events if empty.
The Vite proxy connects REST and WebSocket requests without editing any URL.

If PowerShell blocks unsigned scripts, do not change machine policy: run the same
launcher directly with `python .\scripts\dev.py`.
If a port is occupied, stop the specific conflicting service; the launcher never
kills unrelated processes or silently chooses another port.

## What works without models

- Ten connected SOC screens: Overview, Live Events, Threat Intelligence, Incidents,
  Threat Graph, Network & Endpoint, AI Investigation, Response Center, Model Lab,
  Settings / Data.
- Validated network/endpoint/auth/system events; searchable/paginated event ledger;
  CSV/JSONL preview/import and malformed-row reports; bounded live WebSocket stream.
- Deterministic authentication-burst, outbound-volume, port-sweep and upstream
  suspicious-process rules. Thresholds are research defaults, not tuned guarantees.
- Entity/time-window incident correlation, notes, assignment, acknowledgement,
  closure, evidence timelines, risk component breakdown and sanitized JSON reports.
- Interactive keyboard-accessible graph with node/edge provenance.
- Evidence-grounded deterministic investigation summaries, clearly marked **not an
  active LLM**. Questions and uncertainty are distinguished from findings.
- Approval-gated, audited **simulation-only** response workflow. There is deliberately
  no live blocking, process termination, account disabling or cloud mutation adapter.
- Transparent absent/incompatible model states; optional RF/Isolation Forest/GRU
  loaders. Confusion matrices and PR curves appear only when real metrics are loaded.

The interface uses the requested Obsidian, Warm Paper, Bone, Coral, Moss and Amber
palette with locally installed Instrument Serif, Geist and IBM Plex Mono.
Charts and KPIs come from API data, not invented performance figures.

## Data import

Use **Settings / Data → Preview import → Import valid records**.
Examples are in `data/samples/events.csv` and `events.jsonl` and contain only synthetic
observations/documentation IP ranges. Their fixed timestamps may require **Last year**
when imported later; first-run demo timestamps are anchored to the launch date.

Required: `timestamp` (timezone-aware ISO 8601), `source_type` and `event_name`.
Optional: `event_id`, host/user/IP/protocol fields, `features`, `labels`, `raw_ref`.
Unknown top-level fields are rejected. Event IDs are idempotent.

CSV supports JSON-encoded `features`/`labels`, or columns like
`feature.bytes_out`, `feature.failed_attempts` and `feature.suspicious_process`.
Mapping is a JSON object from input column to normalized name, for example
`{"when":"timestamp","host":"host_id"}`. The importer does **not** invent semantics
for an arbitrary CIC dataset; configure mappings and normalized features explicitly.
Requests are capped at 5 MiB, imports at 5,000 rows, direct batches at 1,000 events.
The report includes the first 100 row errors and states whether more were omitted.
Invalid rows are not silently accepted. Uploads are never executed.

## Models and notebook

The improved notebook is `ml/notebooks/aegiscloud_training.ipynb`.
The original is preserved as `aegiscloud_training.original.ipynb`; your Downloads
originals are unchanged.

1. Install the app dependencies through the launcher.
2. Select the app `.venv` interpreter in Jupyter/VS Code. Optional execution tools:
   `.venv\Scripts\python -m pip install -r ml\requirements-notebook.txt`.
3. Supply legally obtained CSE-CIC-IDS2018 CSV files; no raw dataset is bundled.
4. Configure label/time/entity/excluded columns and held-out labels **before fitting**.
5. Execute the notebook or use `python -m ml.training --config <your-config.json>`
   with the project's interpreter. See `ml/configs/training.example.json`.

The runner implements train-only preprocessing, chronological or capture/group
splits (no random-row fallback), feature-vector deduplication, class-weighted RF,
benign-trained Isolation Forest, validation-derived anomaly threshold, held-out
family evaluation, metrics/CSV/model-card export and checksummed inference bundles.
Optional grouped GRU training requires PyTorch and trustworthy host/time columns.
Optional QLoRA uses four sequential candidates and separate reviewed instruction
datasets, explicit license acceptance and exact model commit revisions. See the
notebook, `ml/llm_experiment.py` and [research evidence](docs/RESEARCH.md).

Install optional GPU dependencies only in a compatible CUDA/Colab environment:
`python -m pip install -r ml/requirements-optional.txt`.
Those optional pins and GPU execution are **not verified on a T4 here**.
No automatic model downloads or training occur at application startup.

### Install trusted artifacts

Copy complete exported `random_forest`, `isolation_forest`, optional `gru` directories
under `ml/artifacts/`. Copy `.env.example` to `.env` and explicitly set
`AEGIS_TRUST_LOCAL_MODELS=true` **only for artifacts you trust**, then restart.
An alternative local directory can be set using `AEGIS_MODEL_DIR`.
The app validates versioned manifests, paths, feature schema and SHA-256 integrity.
**Checksums do not make pickle/joblib files safe. Never load an untrusted artifact.**
Train and serve with the same locked scikit-learn version.

Inference requires exact training feature names in `event.features`; missing or
incompatible inputs yield visible warnings, not fabricated model scores. GRU context
uses persisted same-host events ordered by timestamp; `host_id` must match training
entity semantics and enough context must exist. Online GRU deployment requires
PyTorch; without it the app stays in rules mode. LLM adapters are exported as an
offline experiment and are not automatically deployed into the running application.

## Tests and verification

```powershell
# From project root, after first setup
.\.venv\Scripts\python.exe -m pytest -q
npm.cmd --prefix frontend test
npm.cmd --prefix frontend run build

# While the app is running; writes clearly synthetic test evidence and closes its incident
.\.venv\Scripts\python.exe .\scripts\smoke.py

# Optional full notebook execution on temporary synthetic software-test data
.\.venv\Scripts\python.exe -m pip install -r .\ml\requirements-notebook.txt
.\.venv\Scripts\python.exe .\scripts\validate_notebook.py
```

On Unix use `.venv/bin/python` and `npm` in equivalent commands.
See [test report](docs/TEST_REPORT.md) for actual results, warnings and untested scope,
and [manual smoke workflow](docs/SMOKE_TEST.md) for reproducible browser checks.

## Configuration and operating limits

- Single-device **local analyst session**, no multi-user authentication or role-based
  authorization. Bind only to `127.0.0.1`; do not expose this prototype to a LAN/public
  internet, tunnel it or use it for production monitoring.
- `.env` supports only `AEGIS_` key/value settings; safe defaults are in `.env.example`.
- SQLite database lives in `runtime/aegiscloud.db`. Alembic upgrades run on startup.
- Risk is a weighted heuristic (default 75% strongest detector, 15% asset criticality,
  10% correlation). Taking the strongest detector avoids adding correlated detectors.
  Settings can change weights for new detections only. Incident score is peak observed
  risk; no automatic decay. Context contributions are **not attack probabilities**.
- Correlation uses host, otherwise source IP, otherwise user within a 30-minute
  interval; it is not a full probabilistic or multi-entity campaign engine.
- Graph is rebuilt from the latest 500 persisted events; it is not an unlimited
  graph database. Overview time/severity filters do not change that stated graph scope.
- Live Events can pause updates without pausing ingestion. Reconnection or bounded
  queue overflow triggers REST resynchronization; this is not a durable message bus.
- Retention must be explicitly applied. It removes only expired uncorrelated events;
  incident context/evidence and audit history are intentionally retained.
- Raw sensitive payloads are rejected by selected field-name guards, not a complete
  DLP system. Sanitize input yourself. Sanitized reports omit host/user/IP values,
  free-text notes and raw feature values.
- No production security certification, calibrated probability, live drift estimate,
  real dataset benchmark, LANL validation or guaranteed zero-day detection is claimed.
  Real-dataset GRU and GPU/QLoRA experiments need external data/hardware; measured software-test
  outcomes are not research conclusions.
- Google Cloud, PostgreSQL and Neo4j are future adapters, not runtime requirements.
  Docker is optional in the blueprint and is not included in this release.

## Troubleshooting

- `python` not found: install Python 3.12 with Add to PATH and reopen the terminal.
- Node error: install Node LTS 22.12+ with npm. Node 24.20.0 was tested.
- npm PowerShell execution-policy error: use `npm.cmd`; the launcher uses it on Windows.
- Backend offline: inspect the startup terminal, verify ports 8000/5173, then Retry.
- Empty data: clear search/severity filters, expand the time range or Load synthetic demo.
  Demo seed uses stable IDs and never duplicates existing demo rows.
- Missing models: expected until you install your trusted trained bundles. Rules stay on.
- Training fails on time/label schema: inspect the notebook's quality report and set
  exact column names. A chronological slice with only benign labels cannot train
  a supervised attack classifier; choose representative captures rather than inventing results.
- Optional CUDA error: keep the app in rules mode and resolve the research environment
  separately. No secrets or cloud setup are needed for the app.

## Architecture and release contents

[Architecture and API](docs/ARCHITECTURE.md) documents responsibilities and contracts.

```text
aegiscloud-ai/
  frontend/                 React UI, tests, Vite config, npm lockfile
  backend/app/              schemas, API, services, repositories, detectors, SQLite
  backend/migrations/       Alembic schema migration
  backend/tests/            ingestion, response, leakage and artifact tests
  backend/requirements.lock Fully pinned app/test dependencies
  ml/notebooks/             updated notebook and original supplied notebook
  ml/configs/               research configuration example
  ml/*.py                   tabular/anomaly/GRU/optional QLoRA workflows
  ml/requirements-*.txt     optional notebook and GPU dependencies
  data/samples/             small synthetic CSV/JSONL examples
  docs/                     architecture, research, tests and smoke workflow
  scripts/                  launcher, live smoke, notebook validation, ZIP builder
  start_windows.ps1
  start_unix.sh
  .env.example
  README.md
  LICENSE
  MANIFEST.json             per-file size and SHA-256 inventory
```

The archive excludes `.venv`, `node_modules`, compiled frontend assets, runtime
databases, secrets, caches, raw datasets and trained checkpoints. It contains source
and lockfiles, not a fully offline installer. `MANIFEST.json` lists all archive
payload files except itself (a file cannot contain its own checksum).
The ZIP is accompanied by `aegiscloud-ai.zip.sha256`. Rebuild with
`python scripts/build_release.py` after completing checks.
