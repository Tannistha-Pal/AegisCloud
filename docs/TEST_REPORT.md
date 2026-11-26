# Validation report

Date: 18 November 2026 (local). This report records software verification, not
CSE-CIC-IDS2018 detection accuracy or a production security assessment.

## Environment

- Windows, Python 3.12.10, Node.js 24.20.0, npm 11.19.0.
- Isolated project `.venv`; locked backend dependencies and npm lockfile.
- Actual FastAPI + migrated SQLite + Vite proxy, not a mocked API.
- VS Code integrated browser used for UI verification.

## Completed checks

| Check | Result |
| --- | --- |
| Backend and training integration suite | 23 passed, including actual optional CPU GRU training/export/inference |
| Frontend Vitest suite | 7 passed across 4 test files |
| TypeScript check and Vite production build | Passed |
| Python source compilation | Passed |
| Full updated notebook execution | All 7 code cells passed on 400 temporary synthetic rows; evaluation plot and artifacts produced |
| Initial local launch and frontend proxy health | Passed; 240 seeded events, 36 initial incidents |
| Live API / WebSocket smoke | Passed: ingest, live update, incident, graph provenance, explanation, approval denial, approved simulation, status/notes |
| Live UI event visibility | Unique synthetic event appeared through live stream, searchable and inspectable |
| UI incident workflow | Assignment, persisted note and investigating status verified |
| Persistence after restart | Analyst assignment, note and investigating status re-read successfully in a new application instance |
| UI investigation | Grounded summary cited the actual synthetic event ID and displayed uncertainty |
| UI response workflow | Button disabled before approval/confirmation; approved simulation persisted without real action |
| UI import | JSONL preview showed 3 valid / 0 invalid, then imported 3 records through the UI |
| UI graph | Keyboard activation exposed correct event provenance |
| UI model absence | Rules ready and four optional model slots unavailable, with explicit reasons |
| UI navigation | All ten screens opened with connected API data and no application alerts |
| Offline/recovery state | Forced health request failure produced offline error; retry recovered |
| Responsive sizing | No whole-page horizontal overflow in tested 1280px desktop and 768px tablet graph views |
| Clean extraction first-run setup | Passed: new virtualenv, locked pip install, npm ci, migration, 240 demo events, working frontend proxy |
| Clean extraction backend tests | 22 passed, 1 expected optional-PyTorch skip; no failed tests |
| Clean extraction frontend tests/build | 7 passed; TypeScript and production build passed |
| Clean extraction live smoke | Passed against final source: REST/proxy, live stream, ingestion, incident, graph, explanation, approval gate, simulation and timezone-aware audit |
| Final browser reconnect to clean install | Mission control loaded, stream live, no application alerts; 241 events after one explicit smoke insertion |
| Archive manifest / checksum | ZIP CRC and every payload SHA-256 verified; standalone ZIP checksum generated |

Backend cases cover import preview/no-write, malformed CSV/JSONL, column mapping,
upload limits, timezone validation, selected sensitive-field rejection, host/origin
restrictions, idempotency, correlation windows, graph/evidence linkage, sanitized
export, approval denial/audit, validated risk configuration and evidence-preserving
retention. Training cases verify chronological/group isolation, global duplicate-vector
removal, held-out labels excluded before fitting/tuning, loadable/checksummed artifact
exports and path rejection.

Frontend tests cover error surfacing, multipart boundaries, graph keyboard provenance,
non-fabricated empty charts, real matrix/curve rendering and preservation of an analyst
note drafted while an assignment update is in flight.

## Issues found and resolved during validation

- Notebook plotting needed a NumPy confusion matrix, not its exported JSON list.
  Corrected and the entire notebook re-executed successfully.
- Saving an assignment could clear a note draft entered during the request.
  Corrected and covered by the frontend regression test.
- Audit timestamps restored from SQLite needed explicit UTC offsets for browser
  rendering. Corrected and covered by a backend test.
- WebSocket runtime required an explicit pinned transport dependency. Added.
- RF runtime decisions use the same aggregate non-benign threshold as offline binary
  evaluation. Isolation Forest uses its exported benign-validation threshold rather
  than an unrelated display-score cutoff.
- A transient parallel Vitest worker-start timeout occurred in the shared Windows
  environment. A bounded single-thread-worker configuration passed all 7 cases;
  no test was disabled to obtain the passing result.

## Warnings and unverified scope

- The pinned Starlette test client emits an httpx deprecation warning. The current
  suite passes; this is a future test-transport migration notice, not a suppressed failure.
- No CSE-CIC-IDS2018 raw files were supplied. No real dataset training, measured
  detection quality or model weights are claimed.
- Optional T4/CUDA, full QLoRA candidate training, LLM human evaluation, LANL
  generalization and live distribution drift are unverified/unmeasured.
  The GRU path was trained for one epoch on a small synthetic CPU fixture with
  PyTorch 2.9.1+cpu and its exported adapter successfully performed inference.
  This verifies the software path, not real-dataset performance or T4 compatibility.
- macOS/Linux launcher is provided but not executed on this Windows machine.
  Windows clean installation used the documented `python scripts/dev.py` fallback
  because the machine blocks direct unsigned PowerShell scripts; no machine execution
  policy was changed.
- Local-session architecture is not production authentication or a multi-user boundary.
- A passing smoke test is not a security certification or proof of zero-day detection.

Temporary notebook datasets, outputs and kernelspec are cleaned automatically. Tests
use temporary databases; release ZIP excludes runtime databases, environments, caches,
raw datasets, generated model artifacts and secrets.
