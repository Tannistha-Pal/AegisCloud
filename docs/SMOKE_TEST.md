# AegisCloud Demonstration and Smoke Workflow

## Start the application

From the repository root:

```powershell
.\start_windows.cmd
```

```bash
bash start_unix.sh
```

Open `http://127.0.0.1:5173`. The launcher applies migrations and does not require
AWS credentials. Do not change PowerShell execution policy; use the `.cmd` launcher
or `python .\scripts\dev.py`.

## Synthetic permission workflow

1. Select **Demonstrations** and verify every scenario is labeled `SYNTHETIC`.
2. Run the normal Payment-Service scenario and confirm no drift.
3. Run the expanded, wildcard, excessive-privilege, and sensitive-IAM scenarios.
4. Confirm the displayed delta, score, triggered rules, impact, and remediation match
   the scenario's expected result.
5. Open **Drift findings**, review a finding, and change its status.
6. Reload and confirm the review state persists.
7. Export JSON and CSV. Confirm formula-leading identity names are neutralized.
8. Reset scenario data with `RESET DEMO`; confirm unrelated records and audit history
   remain.

## Permission baseline workflow

1. Load synthetic samples or register a local identity.
2. Open **Identity inventory** and inspect the latest permission snapshot.
3. Capture a baseline and verify the snapshot timestamp and grant count.
4. Submit a changed policy snapshot.
5. Confirm additions/removals, explicit Deny changes, resource scope, and conditions
   are distinct.
6. Submit malformed or unsupported policy input and confirm it is rejected without
   silently approximating semantics.

## Trust-policy workflow

1. Open a role and enter a trust-policy JSON document.
2. Save it as `operator-supplied`; confirm no AWS resource is changed.
3. Capture a trust baseline and review the source label.
4. Submit a changed principal/action/condition and verify the trust finding is
   separate from permission findings.
5. Add an unsupported field. Confirm the raw construct is retained and a warning
   explains that semantics were not evaluated.
6. Save the unchanged unsupported construct again and confirm no false finding is
   created.

## Mock AWS collection workflow

The automated tests use Botocore Stubber. To exercise the UI with a mocked response,
use the test harness or a local stubbed test service; do not enter real credentials
for this demonstration.

1. Configure a region and optional profile reference.
2. Test credential availability. The UI must distinguish `not_configured`,
   `missing_credentials`, `connected`, and `error`.
3. Enumerate roles and select one role.
4. Confirm role ARN, role ID, path, creation time, and description are shown.
5. Collect the selected role or all accessible roles.
6. Confirm `complete`, `partial`, or `failed` is displayed accurately.
7. Open a collection's policy-version details.
8. Confirm the default version is labeled `ACTIVE DEFAULT`; historical versions are
   labeled `HISTORICAL` and never become active permissions.
9. Trigger an AccessDenied or NoSuchEntity fixture and confirm successful resources
   remain visible while errors are explicit.

No live AWS account is required, and no AWS write operation is performed.

## CloudTrail workflow

1. Open **CloudTrail** and upload a JSON object, event array, or `Records` array.
2. Confirm event name, time, actor, account, target, source IP, and source label.
3. Upload the same event again and confirm it is deduplicated.
4. Upload an event with a missing timestamp or actor and confirm it is marked
   `incomplete` with unavailable fields listed.
5. Upload a non-IAM event or an account-only IAM event and confirm no correlation.
6. Upload a supported IAM mutation event with an exact role ARN/name and confirm a
   possible-evidence correlation appears.
7. Confirm every correlation states it is not proof of causation.

## Automated checks

```powershell
.\.venv\Scripts\python.exe -m pytest -q
npm.cmd --prefix frontend test
npm.cmd --prefix frontend run build
.\.venv\Scripts\python.exe -m pip_audit -r backend\requirements.lock
npm.cmd --prefix frontend audit --audit-level=high
git diff --check
```

Backend tests use temporary SQLite databases. The optional PyTorch test may skip if
the optional dependency is unavailable.

## Known limitations

- AWS collection is mock-tested, not live-account validated.
- CloudTrail input is uploaded-file-only.
- Correlations are evidence matches, not proof of causation.
- Conditions and effective permissions are not evaluated.
- The application remains loopback-only and is not ready for public deployment.
