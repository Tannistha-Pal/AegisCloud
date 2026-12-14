# AegisCloud — Local IAM Policy Drift

AegisCloud is a local-first IAM/workload identity inventory and policy-drift review
prototype. It runs on synthetic or operator-supplied JSON policy snapshots:
FastAPI, SQLite/SQLAlchemy, Alembic and a React/Vite dashboard. Synthetic mode does
not require an AWS account, credentials, Boto3, CloudTrail, or external services.

The local workflow is:

1. Load deterministic synthetic identities or run one of five scenario demonstrations.
2. Register a local identity or select a synthetic identity.
3. Add a policy snapshot and explicitly capture its baseline.
4. Submit a newer policy and compare normalized Allow and Deny grants, including
   resources and syntactic condition changes.
5. Review changes and explainable heuristic risk, then approve, dismiss, resolve, or
   reopen a finding.

`approved` means a local analyst reviewed the finding. It never changes a cloud or
local IAM policy. The engine identifies **syntactic policy drift**, not authorization
impact: it does not calculate AWS effective permissions or evaluate trust relationships.

## Run locally

Prerequisites: Python 3.12 or 3.13 and Node.js 22.12+ with npm.

```powershell
# Windows PowerShell, from the repository root
.\start_windows.cmd
```

```bash
# macOS/Linux, from the repository root
bash start_unix.sh
```

Open http://127.0.0.1:5173. To stop the app, press Ctrl+C in the launcher terminal.
The launcher binds locally, installs the locked backend/frontend dependencies when
needed, and starts the API and UI. Startup applies Alembic migrations. It does not
seed IAM identities automatically; click **Load synthetic sample** in the UI or call
`POST /api/identities/seed`.

The `.cmd` launcher works with standard PowerShell execution policies and does not
require changing or bypassing the system policy. To run the Python launcher directly,
use `python .\scripts\dev.py`.

If PowerShell blocks the unsigned startup script, leave execution policy unchanged
and run `python .\scripts\dev.py` from the repository root instead.
The Vite proxy defaults to `http://127.0.0.1:8000`; set `AEGIS_API_TARGET` to point
it at another local API port when running an isolated development instance.

The default SQLite database is `runtime/aegiscloud.db`. Configure a different local
database with `AEGIS_DATABASE_URL`. Migration `0002` adds IAM domain tables, and
`0003` adds Deny-delta columns without dropping or rewriting existing telemetry/SOC
tables or rows. Existing legacy SOC API/data and ML code are retained, but are not
the IAM product workflow.

## Local API and review

Interactive API documentation: http://127.0.0.1:8000/docs while running.

| Method | Route | Purpose |
|---|---|---|
| `GET` | `/api/dashboard` | API-backed identity/finding totals, pending reviews, risk distribution, recent snapshots |
| `GET` | `/api/identities?q=&identity_type=&page=&size=` | Search normalized identity inventory |
| `POST` | `/api/identities` | Register a local identity (no provider credentials or external calls) |
| `POST` | `/api/identities/seed` | Idempotently load synthetic identities and starting policy snapshots |
| `GET` | `/api/identities/{id}` | Identity, baseline/current comparison, and snapshot history |
| `POST` | `/api/identities/{id}/baseline` | Capture the latest valid snapshot as a baseline |
| `POST` | `/api/identities/{id}/snapshots` | Validate/persist a policy snapshot and compare it with the latest baseline |
| `GET` | `/api/demo/scenarios` | List five synthetic scenarios and expected outcomes |
| `POST` | `/api/demo/scenarios/{scenario_id}/run` | Persist and execute a scenario demonstration |
| `POST` | `/api/demo/reset` | Remove scenario-tagged records only (exact confirmation required) |
| `GET` | `/api/findings?status=&identity_id=&page=&size=` | List policy drift findings |
| `GET` | `/api/findings/{id}` | Finding details and risk-rule explanations |
| `PATCH` | `/api/findings/{id}` | Set `status` to `open`, `approved`, `dismissed`, or `resolved` |
| `GET` | `/api/findings/export?format=json\|csv` | Download findings |
| `GET` | `/api/aws/status` | AWS provider-chain status and connection metadata |
| `PUT` | `/api/aws/config` | Save region/profile configuration without secrets |
| `POST` | `/api/aws/test` | Validate STS account access |
| `POST` | `/api/aws/collect` | Read-only IAM role collection |
| `GET` | `/api/aws/collections` | AWS collection history |
| `GET` | `/api/aws/collections/{id}` | Collection details and errors |
| `GET` | `/api/aws/collections/latest` | Latest successful or partial collection |
| `POST` | `/api/trust/identities/{id}/snapshots` | Add a trust-policy snapshot |
| `POST` | `/api/trust/identities/{id}/baseline` | Capture a trust baseline |
| `GET` | `/api/trust/identities/{id}/comparison` | Compare trust baseline and current snapshot |
| `GET/PATCH` | `/api/trust/findings/{id}` | List/filter or review trust findings |
| `POST` | `/api/cloudtrail/upload` | Upload CloudTrail JSON |
| `GET` | `/api/cloudtrail/events` | Investigate uploaded event history |
| `GET` | `/api/cloudtrail/findings/{id}/correlations` | View possible finding correlations |

Example capture and compare:

```json
POST /api/identities/syn_role_worker/baseline
{"note":"Reviewed local fixture"}
```

```json
POST /api/identities/syn_role_worker/snapshots
{
  "label":"reviewed policy snapshot",
  "policy_document":{
    "Version":"2012-10-17",
    "Statement":[
      {"Effect":"Allow","Action":"sqs:ReceiveMessage","Resource":"arn:aws:sqs:us-east-1:111122223333:orders"},
      {"Effect":"Allow","Action":"iam:PassRole","Resource":"*"}
    ]
  }
}
```

Actions are normalized case-insensitively; resource strings are preserved. Statement
and action/resource arrays are supported, and duplicate grants are collapsed. JSON
key ordering or formatting alone does not create drift. Conditions are preserved and
compared as JSON, but their meaning is not evaluated. Explicit Deny deltas are
reported separately from Allow grants; they are not treated as Allow permissions.
`NotAction`, `NotResource`, and principal-based forms are rejected with a clear
validation error. Unsupported policy constructs are not silently approximated.

Risk is a deterministic review heuristic, not a probability or AWS risk rating.
Added grants can trigger documented points for new Allow permissions, wildcard action
or resource, privileged IAM/role actions, secret reads, destructive actions, data
writes, KMS decryption, sensitive resource names, and condition changes. Removing an
Allow grant by itself scores zero and is explicitly described as a removal, not a
security threat. Adding an explicit Deny scores zero; removing a Deny guardrail gets
a documented rule because it may remove a restriction elsewhere. Each finding
includes a capped score (0–100), risk level, triggered rules, explanation, potential
impact, and remediation. A narrower resource scope is identified separately and does
not receive privilege-expansion points. A broader matching resource pattern is also
reported as a scope expansion; its wildcard/resource points explain its contribution.

## Synthetic scenario demonstrations

The **Demonstrations** page includes five ready-to-run, explicitly labeled scenarios:
Normal Payment-Service, expanded S3 access, wildcard S3 permissions, excessive
Backup-Service privileges, and sensitive IAM permissions on an application identity.
Each card provides the identity configuration, baseline and modified JSON policy,
expected drift/risk explanation, and the actual result after running it.

Use the **Reset scenario data** control and type `RESET DEMO` to confirm. The API
requires `{"confirm":"RESET_DEMO_SCENARIOS"}`. Reset removes only tagged scenario
identities and their snapshots, baselines, and findings. It preserves unrelated
identities and all audit history.

## Current scope and limitations

Phase 3 adds optional read-only AWS collection, trust-policy drift findings, and
uploaded CloudTrail event investigation. The AWS collector uses Boto3 and the standard
AWS credential provider chain. It never writes to AWS and never stores raw credentials.
AWS collection is unavailable until credentials and permissions are configured; the
application remains fully usable in synthetic/local mode.

Trust-policy analysis normalizes principals, actions, and conditions and produces
separate findings. It does not evaluate effective AWS authorization or claim that an
external principal is malicious. CloudTrail support is based only on uploaded JSON
files. Event-to-finding matches are labeled possible correlations, not proof of
causation. Live CloudTrail monitoring is not implemented.

The prior SOC event/incident APIs and ML research modules remain in the repository
for data/history compatibility; the active React UI now presents IAM inventory,
baselines and drift findings instead.

## Tests

```powershell
.\.venv\Scripts\python.exe -m pytest -q
npm.cmd --prefix frontend test
npm.cmd --prefix frontend run build
```

See [architecture and API](docs/ARCHITECTURE.md), [synthetic workflow](docs/SMOKE_TEST.md),
and [validation report](docs/TEST_REPORT.md).
