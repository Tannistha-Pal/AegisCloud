# Reproducible smoke workflow

1. Extract the release to a new directory. Install Python 3.12 and Node 22.12+.
   Run `start_windows.ps1` or `bash start_unix.sh`. Do not manually configure URLs.
2. Open http://127.0.0.1:5173. Confirm the synthetic banner, 240 initial observations
   and rules-ready/model-unavailable statuses. Inspect browser network responses:
   `/api/health` must come through port 5173 and report database ready.
3. Open Live Events, enter a unique event ID in Global search. POST a current,
   timezone-aware auth event with that ID and `features.failed_attempts=15` using
   the API docs. Confirm the row appears without Refresh; inspect its detail.
4. Pause the stream, ingest another event, confirm paused view stays unchanged;
   resume and confirm REST resynchronization catches up.
5. Search for the host, open Incidents and inspect its correlated finding. Assign
   an analyst, acknowledge/investigate, add a note, refresh and verify persistence.
6. Open Threat Graph. Select or keyboard-activate a host node. Verify its displayed
   event IDs exist in the event ledger. The API supports incident-scoped graphs.
7. Open AI Investigation, choose the incident and Build evidence summary. Every
   finding must cite actual event IDs; the mode must say deterministic, not LLM.
8. Open Response Center, select an incident, preview an action. Simulation cannot
   run until its checkbox and exact text are supplied. Inspect audit trail afterward.
   `scripts/smoke.py` also checks the backend denies an unapproved execution.
9. In Settings / Data preview/import both sample formats. Try invalid JSONL lines,
   missing timezone, invalid source type and an unsupported file extension. Confirm
   useful errors and no crash. Invalid rows must be excluded, not accepted.
10. Inspect all other navigation views. In Model Lab, missing artifacts must not
    produce invented benchmark metrics. If trusted trained bundles are installed,
    verify real matrix/curve data and clear drift-unmeasured status.
11. Export an incident report. Host/user/IP values and free-text notes must be omitted,
    while event provenance and detector version remain.
12. Check at 1280px desktop and 768px tablet widths, then use keyboard focus/Enter
    to navigate graph nodes. No whole-page horizontal overflow should occur.
13. Stop the launcher with Ctrl+C. Both ports should become free. Start again and
    confirm analyst edits persist, not a freshly fabricated dashboard.

Automated live equivalent for core data path:
`<project-python> scripts/smoke.py`.
The test inserts clearly synthetic evidence and closes its own incident; audit
history remains by design. Backend integration tests use temporary databases.
