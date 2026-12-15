# AegisCloud Architecture

## System overview

```mermaid
flowchart TB
  subgraph Local["Loopback-only local workspace"]
    Browser[React and TypeScript UI]
    Vite[Vite development server]
    API[FastAPI API]
    DB[(SQLite)]
  end
  Browser --> Vite
  Vite -->|same-origin /api proxy| API
  API --> DB
  API --> IAM[IAM policy and trust engines]
  IAM --> DB
  API --> Collector[AWS IAM collector]
  Collector -->|read-only operations| AWS[AWS IAM and STS]
  Collector --> DB
  Upload[CloudTrail JSON] --> API
  API --> CT[CloudTrail parser and correlation]
  CT --> DB
```

The application binds to `127.0.0.1`, rejects unapproved origins and cross-site
requests, and uses `TrustedHostMiddleware`. It is a single-device local workspace,
not a public or multi-user service.

## Backend layers

- `backend/app/main.py` owns FastAPI routing, transactions, audit events, local
  boundary middleware, and response schemas.
- `backend/app/schemas.py` validates external request shape and lengths.
- `backend/app/iam.py` parses permission policies, normalizes grants/denials,
  compares baselines, calculates deterministic heuristics, and creates synthetic
  scenarios.
- `backend/app/trust_policy.py` normalizes supported trust constructs, preserves
  unsupported values, and compares trust baselines.
- `backend/app/aws_collector.py` uses Boto3 read-only operations, pagination,
  bounded retries, and safe error descriptions.
- `backend/app/aws_integration.py` persists AWS roles, policy snapshots, historical
  managed-policy versions, trust snapshots, and findings.
- `backend/app/cloudtrail.py` parses uploaded JSON and preserves incomplete evidence.
- `backend/app/db.py` defines SQLAlchemy models and SQLite configuration.
- `backend/migrations/` contains additive Alembic revisions.

## Permission drift path

```mermaid
sequenceDiagram
  participant Analyst
  participant UI
  participant API
  participant Engine
  participant SQLite
  Analyst->>UI: Submit permission policy
  UI->>API: POST /api/identities/{id}/snapshots
  API->>Engine: Validate and normalize Allow/Deny grants
  Engine-->>API: Grants, denials, warnings
  API->>SQLite: Persist snapshot
  API->>Engine: Compare with captured baseline
  Engine-->>API: Deltas, rules, heuristic score
  API->>SQLite: Persist finding when drift exists
  API-->>UI: Snapshot, comparison, finding
```

The baseline is a reference to a persisted snapshot. JSON formatting and object-key
ordering do not create drift. Conditions are compared syntactically but not
evaluated. Effective AWS authorization is not calculated.

## Trust drift path

Trust policies are analyzed separately from permission policies. Supported
principals/actions/conditions are normalized, while unsupported constructs remain
in the raw document and are reported as warnings. A changed unsupported construct
creates a trust-drift record without inferred risk points. The UI labels manual
entries `operator-supplied`; AWS-collected entries remain `aws-collected`.

## AWS collection path

```mermaid
flowchart LR
  Config[Region and optional profile] --> Chain[AWS credential provider chain]
  Chain --> STS[STS GetCallerIdentity]
  STS --> Roles[IAM role enumeration]
  Roles --> Role[Selected or all roles]
  Role --> Trust[Trust policy]
  Role --> Attached[Attached managed policies]
  Attached --> Versions[All policy versions]
  Role --> Inline[Inline policies]
  Trust --> Snapshots[Trust snapshots]
  Attached --> Active[Default-version active policy]
  Versions --> History[Historical version table]
  Inline --> Active
  Active --> Permission[Permission snapshot]
  Snapshots --> DB[(SQLite)]
  Permission --> DB
  History --> DB
```

AWS operations are read-only and use bounded connect/read timeouts with three
attempts for retryable throttling/network failures. Resource-level failures are
recorded, successful resources remain available, and the run is marked `partial`.
No partial run is presented as `complete`.

## CloudTrail evidence path

```mermaid
flowchart LR
  File[CloudTrail JSON file] --> Parse[Records/event-array parser]
  Parse --> Extract[Event, actor, account, target, policy fields]
  Extract --> Store[Source-preserving event record]
  Store --> Filter[Supported IAM mutation event filter]
  Filter --> Match[Exact ARN/name/policy match]
  Match --> Window[Snapshot-time window]
  Window --> Correlation[Possible evidence correlation]
  Correlation --> UI[Explanation and unavailable fields]
```

Correlations require a supported IAM mutation event and exact resource evidence.
Account/time-only matching is intentionally absent. Missing timestamps or actors
are preserved and marked incomplete; exact-resource evidence can still be shown
with medium confidence and explicit limitations. Correlations never claim
causation.

## Persistence

| Migration | Purpose |
|---|---|
| `0001` | Existing telemetry/SOC tables |
| `0002` | IAM identities, snapshots, baselines, findings |
| `0003` | Explicit Deny and condition persistence |
| `0004` | AWS runs/connections, trust, CloudTrail, correlations |
| `0005` | Historical AWS managed-policy versions |
| `0006` | Nullable CloudTrail timestamps, evidence quality fields, trust correlation uniqueness |

Migrations are additive. Existing rows remain available. SQLite foreign keys and
busy timeout are enabled.

## API contracts

The OpenAPI specification is available at `/docs`. Important status behavior:

- `422` indicates invalid request or policy shape.
- `404` indicates an unknown resource.
- `409` indicates a database or prerequisite conflict.
- `502` indicates an AWS operation could not be completed safely.
- AWS collection responses distinguish `complete`, `partial`, and `failed`.

## Security boundary

- Loopback-only binding and trusted host/origin checks.
- No public CORS configuration.
- 5 MiB request limit.
- CSV formula-prefix neutralization.
- Sensitive CloudTrail field redaction.
- No AWS secrets accepted or persisted.
- No AWS mutation operations.
- No authentication/authorization for a public or multi-user deployment.

Authentication and authorization must be separately designed and reviewed before
the application leaves the local machine.

## Validation boundary

Automated AWS tests use Botocore Stubber and mocked inputs. They validate request
shape, pagination, collection persistence, failure handling, and historical
versions, but do not validate a real AWS account. Live AWS validation remains
blocked until an authorized account and credentials are available.
