# AegisCloud

AegisCloud is a local-first cloud identity drift detection and security-analysis
workspace. It inventories IAM identities, compares permission and trust-policy
snapshots with analyst-approved baselines, explains deterministic risk findings,
optionally collects read-only AWS IAM configuration, and investigates uploaded
CloudTrail evidence.

## Problem statement

IAM changes are difficult to review because permission grants, role trust policies,
managed-policy versions, and audit events are stored in separate systems. AegisCloud
creates a local, explainable review workflow that preserves provenance and avoids
claiming effective authorization where only declared policy data is available.

## Objectives

- Maintain normalized IAM identity and policy snapshots.
- Detect permission, resource-scope, condition, and trust-policy drift.
- Preserve AWS collected configuration and historical managed-policy versions.
- Separate synthetic, mocked, operator-supplied, AWS-collected, and uploaded evidence.
- Explain findings without treating heuristic scores as AWS authorization decisions.
- Keep the application loopback-only and do not expose credentials or public access.

## Key features

- Synthetic IAM scenarios and operator-created identities.
- Permission baselines, Allow/Deny drift, scope changes, condition changes, and
  explainable risk findings.
- Trust-policy baselines, principal/account/service/wildcard/condition drift, and
  explicit unsupported-construct warnings.
- Optional AWS provider-chain connection and read-only role collection.
- Role enumeration and individual-role selection.
- Attached managed-policy version enumeration, default-version identification,
  URL-decoded policy documents, and historical version persistence.
- Complete, partial, and failed collection states with bounded retries and
  per-resource errors.
- CloudTrail JSON upload, duplicate handling, incomplete-record preservation, and
  exact resource/event correlation with no-causation labeling.
- CSV formula-prefix protection and sanitized CloudTrail sensitive fields.
- API-backed React dashboard, snapshots, baselines, findings, provenance, and
  collection history.

## Implementation status

| Status | Capability |
|---|---|
| COMPLETED | Synthetic IAM policy drift, permission/trust baselines, finding review, CSV export |
| COMPLETED | Mocked AWS role/policy collection, pagination, retries, historical policy versions |
| COMPLETED | Operator-supplied trust workflow and unsupported-construct preservation |
| COMPLETED | Uploaded CloudTrail parsing, deduplication, incomplete evidence, exact correlation |
| MOCK-TESTED | AWS collection and policy-version retrieval using Botocore Stubber |
| NOT LIVE-VALIDATED | AWS collection against an authorized real account |
| PLANNED | Authentication/authorization for any future non-loopback deployment |
| PLANNED | Live CloudTrail ingestion and effective AWS permission evaluation |

## Technology stack

- Backend: Python 3.12/3.13, FastAPI, Pydantic, SQLAlchemy, SQLite, Alembic.
- AWS: Boto3 and Botocore, standard AWS credential provider chain.
- Frontend: React 19, TypeScript 7, Vite 7.
- Tests: Pytest, Vitest, Testing Library, Botocore Stubber.
- CI: GitHub Actions, pip-audit, npm audit, Gitleaks.

## Architecture

```mermaid
flowchart LR
  UI[React dashboard] --> API[FastAPI local API]
  API --> IAM[IAM policy and trust engines]
  IAM --> DB[(SQLite and Alembic)]
  API --> AWS[AWS IAM and STS read-only calls]
  AWS --> DB
  CT[CloudTrail JSON upload] --> Parser[Validated extraction]
  Parser --> Correlation[Exact evidence correlation]
  Correlation --> DB
  DB --> UI
```

The backend uses additive migrations and retains the existing SOC/telemetry tables.
AWS data is stored with explicit source labels. Historical managed-policy versions
are separate from active permission snapshots, so old versions never become active
permissions automatically.

## Project structure

```text
backend/app/          FastAPI routes, models, IAM/AWS/trust/CloudTrail services
backend/migrations/   Additive Alembic revisions 0001 through 0006
backend/tests/        Backend unit, integration, migration, and mocked AWS tests
frontend/src/         React dashboard, API client, types, styles, and tests
scripts/dev.py        Local dependency/bootstrap and loopback launcher
docs/                 Architecture, smoke workflow, test report, and research evidence
.github/workflows/    Reproducible CI and security checks
runtime/              Default local SQLite database and generated runtime files
```

## Installation

Prerequisites:

- Python 3.12 or 3.13.
- Node.js 22.12 or newer with npm.
- No AWS account is required for synthetic or mocked workflows.

Windows:

```powershell
.\start_windows.cmd
```

macOS/Linux:

```bash
bash start_unix.sh
```

The launcher creates `.venv`, installs the locked Python dependencies, runs
`npm ci`, applies migrations, and starts:

- UI: `http://127.0.0.1:5173`
- API: `http://127.0.0.1:8000`
- OpenAPI: `http://127.0.0.1:8000/docs`

To run without the PowerShell script, use `python .\scripts\dev.py`.

## Local development

```powershell
.\.venv\Scripts\python.exe -m uvicorn app.main:app --app-dir backend --host 127.0.0.1 --port 8000
npm.cmd --prefix frontend run dev
```

Use a disposable database while testing:

```powershell
$env:AEGIS_DATABASE_URL = "sqlite:///C:/path/to/aegiscloud-test.db"
```

## Environment configuration

Copy `.env.example` to `.env` only when overrides are required. The launcher accepts
only `AEGIS_` entries from `.env`; AWS configuration is read through the standard
provider chain.

| Variable | Purpose |
|---|---|
| `AEGIS_DATABASE_URL` | Optional SQLite database URL |
| `AEGIS_SEED_DEMO` | Set `true` only to seed legacy demo telemetry |
| `AEGIS_TRUST_LOCAL_MODELS` | Explicit opt-in for trusted local ML artifacts |
| `AEGIS_MODEL_DIR` | Trusted local model directory |
| `AWS_REGION` / `AWS_DEFAULT_REGION` | Optional AWS region |
| `AWS_PROFILE` | Optional profile name; credentials remain provider-managed |

AegisCloud never asks for, reads from request fields, logs, or stores raw AWS secret
access keys or session tokens.

## AWS configuration

Configure an optional profile/region in **AWS integration**, or use environment,
shared credentials, SSO, ECS/EKS, EC2, or another standard provider-chain source.
The application uses only these read-only IAM/STS operations:

```text
sts:GetCallerIdentity
iam:ListRoles
iam:GetRole
iam:ListAttachedRolePolicies
iam:GetPolicy
iam:ListPolicyVersions
iam:GetPolicyVersion
iam:ListRolePolicies
iam:GetRolePolicy
```

The least-privilege policy should grant only those actions for the intended account.
No IAM write or delete action is used. AWS collection is optional and no live account
has been used for validation in this repository.

## API overview

| Method | Route | Purpose |
|---|---|---|
| `GET` | `/api/health` | Local database and boundary status |
| `GET` | `/api/dashboard` | API-backed metrics |
| `GET/POST` | `/api/identities` | Inventory and local identity registration |
| `POST` | `/api/identities/{id}/baseline` | Capture permission baseline |
| `POST` | `/api/identities/{id}/snapshots` | Store and compare permission snapshot |
| `GET/PATCH` | `/api/findings/{id}` | Inspect/review permission findings |
| `GET` | `/api/findings/export?format=json\|csv` | Export permission findings |
| `GET` | `/api/aws/status` | Provider-chain connection status |
| `PUT` | `/api/aws/config` | Store region/profile reference only |
| `POST` | `/api/aws/test` | Validate STS identity |
| `GET` | `/api/aws/roles` | Enumerate role metadata |
| `POST` | `/api/aws/collect` | Collect all roles or one selected role |
| `GET` | `/api/aws/collections/{id}/policy-versions` | Inspect retained historical versions |
| `POST` | `/api/trust/identities/{id}/snapshots` | Store trust snapshot |
| `POST` | `/api/trust/identities/{id}/baseline` | Capture trust baseline |
| `GET` | `/api/trust/identities/{id}/comparison` | Compare trust baseline/current snapshot |
| `POST` | `/api/cloudtrail/upload` | Upload CloudTrail JSON |
| `GET` | `/api/cloudtrail/events` | Investigate uploaded events |
| `GET` | `/api/cloudtrail/findings/{id}/correlations` | Inspect evidence correlations |

## Testing

```powershell
.\.venv\Scripts\python.exe -m pytest -q
npm.cmd --prefix frontend test
npm.cmd --prefix frontend run build
.\.venv\Scripts\python.exe -m pip_audit -r backend\requirements.lock
npm.cmd --prefix frontend audit --audit-level=high
git diff --check
```

Backend tests use temporary SQLite databases. AWS tests use Botocore Stubber and
never require credentials. Frontend tests cover role selection, collection state,
trust editing/baselines, incomplete CloudTrail evidence, API errors, and the existing
synthetic workflow.

## Security features

- Loopback-only host binding and trusted-host/origin checks.
- No public CORS configuration or unauthenticated network exposure.
- Request-size limits and Pydantic input validation.
- Read-only AWS API calls, bounded timeouts/retries, and provider-chain credentials.
- No raw AWS secrets in configuration, database, logs, or API responses.
- CSV formula-prefix neutralization.
- Sensitive CloudTrail field redaction.
- Exact-resource and supported-event CloudTrail correlation without account-only
  matching.
- Explicit incomplete/partial evidence status and no findings from incomplete
  collection data.
- Additive migrations that preserve legacy SOC and IAM records.

Authentication and authorization are intentionally not implemented for the current
single-device local workspace. They must be designed and reviewed separately before
any future deployment beyond loopback.

## Known limitations

- No live AWS account validation.
- No effective AWS permission evaluation or condition-language evaluation.
- No resource-policy, SCP, permission-boundary, or cross-account authorization model.
- CloudTrail ingestion is file-based; live monitoring is not implemented.
- Correlations are evidence matches, not proof of causation.
- The application is not production-ready for public or multi-user deployment.

## Future improvements

- Authorized live-account validation and a documented least-privilege test account.
- Authentication, authorization, audit isolation, and deployment hardening.
- Live CloudTrail ingestion and event replay.
- Effective permission and trust-policy semantic evaluation.
- CI-supported migration downgrade/upgrade matrix and release artifacts.

See [architecture](docs/ARCHITECTURE.md), [demonstration workflow](docs/SMOKE_TEST.md),
and [test report](docs/TEST_REPORT.md).
