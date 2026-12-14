# Phase 2 IAM Drift Smoke Workflow

## Five-scenario demonstration

1. Start from the repository root with `.\start_windows.ps1` (or `bash start_unix.sh`
   on macOS/Linux), then open http://127.0.0.1:5173. If PowerShell blocks the
   unsigned script, use `python .\scripts\dev.py`; do not change execution policy.
2. Select **Demonstrations**. Verify all five cards are labeled **SYNTHETIC**:
   Normal Payment-Service, expanded S3 access, wildcard S3 permissions,
   Backup-Service excessive privileges, and sensitive application IAM permissions.
3. Expand each card and inspect its initial identity configuration, baseline policy,
   modified policy, expected deltas, triggered rules, and risk explanation.
4. Run each scenario. Normal Payment-Service must report no drift. The others should
   create persisted findings with expected Allow deltas and rule-based scores.
   The page shows expected and actual explanations side-by-side.
5. To reset only these runs, type `RESET DEMO` and select **Reset scenario data**.
   Verify scenario identities/findings disappear while non-demo records and audit
   history remain. Do not expect unrelated synthetic sample identities to be removed.

## Manual baseline-to-review workflow

1. Check that the dashboard totals and risk distribution load from the API. A fresh
   database begins with no identities; click **Load synthetic sample** to add sample
   identities. No AWS credentials are requested.
2. Open **Identity inventory**, select a synthetic identity, and inspect its latest
   snapshot. Capture a baseline and verify the persisted timestamp/grant count.
3. Add a changed policy snapshot (or click **Add sample drift**). The baseline should
   remain unchanged. Review the side-by-side comparison: additions and removals are
   visibly distinct, as are explicit Deny and condition changes.
4. Open **Drift findings**. Check score, level, triggered rules, reason, potential
   impact, remediation, timestamps, and approval state.
5. Approve or dismiss the finding, then reload. Confirm the state persists. Check
   JSON/CSV exports and ensure the finding is present. A review action never changes
   IAM policy.
6. Submit an unsupported policy construct such as `NotAction` or malformed input.
   The API/UI should return a clear validation error and not silently approximate it.

## Live API smoke

With the backend and Vite frontend running:

```powershell
.\.venv\Scripts\python.exe .\scripts\smoke.py
```

```bash
.venv/bin/python scripts/smoke.py
```

The script calls the API through the UI proxy, ensures synthetic fixtures exist,
captures a baseline, stores a changed policy snapshot, verifies permission deltas
and privileged-action risk, updates review status, exercises JSON/CSV exports, and
verifies malformed-policy rejection. It marks its finding resolved but retains smoke
snapshots and audit history. Run against a disposable database if that history is not
desired.

## Automated P0 checks

```powershell
.\.venv\Scripts\python.exe -m pytest -q
npm.cmd --prefix frontend test
npm.cmd --prefix frontend run build
```

Backend tests use temporary SQLite databases and do not alter `runtime/aegiscloud.db`.
They exercise the addition/removal, resource scope, statement, condition, arrays,
explicit Deny, normalization, risk, scenario expectations/reset, review status,
dashboard, and persistence workflows. Frontend tests cover API-backed dashboard
values, baseline/current comparison, finding explanations, synthetic scenario UI and
exact reset confirmation.

## P0 limits

The engine compares syntactic declared policy statements. It does not evaluate AWS
effective permissions, explicit-Deny precedence, condition logic, resource policies,
trust policies, service control policies, permission boundaries, or cross-account
role paths. AWS Boto3 collection, CloudTrail and advanced trust/correlation analysis
are not implemented.
