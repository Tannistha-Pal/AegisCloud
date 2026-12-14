# Architecture — Local IAM Policy Drift

## Local IAM data path

```text
React identity inventory / baseline review / findings
  -> Vite same-origin /api proxy
  -> FastAPI request schemas and local-only routes
  -> policy parser (shape validation, normalized Allow/Deny Action × Resource grants)
  -> SQLite / SQLAlchemy:
       iam_identities
       iam_policy_snapshots
       iam_policy_baselines
       iam_drift_findings
  -> baseline comparison (Allow, Deny, resource scope and condition changes)
  -> deterministic risk rules and finding explanation
  -> dashboard / scenario lab / findings / JSON or CSV export
```

`backend/app/schemas.py` validates API request shape. `backend/app/iam.py` owns policy
parsing, synthetic fixtures, normalized grants, delta comparison, risk rules and API
projection helpers. `backend/app/main.py` coordinates requests, transactions, audit
events and error responses. SQLAlchemy models live in `backend/app/db.py`.

Alembic revision `0002` adds IAM tables and indexes; `0003` adds separate Deny
snapshot/finding data. These follow existing revision `0001` and do not alter, rename
or delete existing SOC/telemetry tables or rows.
`backend/migrations/env.py` loads the shared SQLAlchemy metadata. The domain uses
separate tables so IAM records do not rely on or overwrite legacy event/incident
records.

The UI reads all identity and dashboard values from API responses. On an empty
database, the inventory and finding screens present explicit empty states; the
operator can deliberately load synthetic fixtures. No AWS request, model inference,
credential lookup, or third-party call is part of this data path.

## Policy parsing and comparison contract

Accepted identity policy input is a JSON object with a non-empty `Statement` object
or array. Every statement must supply `Effect` (`Allow` or `Deny`), explicit `Action`
and `Resource` strings or non-empty arrays. Action/resource arrays produce a normalized Cartesian product; action names are
lowercased, resource identifiers preserved, and duplicate grants removed. Conditions
are canonicalized by JSON key order and retained as part of the normalized grant.
Explicit Deny statements are persisted separately from Allow grants.

`NotAction`, `NotResource`, `Principal` and `NotPrincipal` are rejected because their
meaning is outside this finite identity-grant model. Conditions are compared
syntactically but not evaluated. Explicit Deny deltas are reported separately and
never treated as Allow permissions. Findings therefore report declared-policy
syntactic drift; they do not represent AWS effective permissions.

Given the latest baseline grant set `B` and submitted policy grant set `S`:

```text
Allow added/removed = current normalized grants −/ baseline normalized grants
Deny added/removed  = current normalized Deny grants −/ baseline normalized Deny grants
```

The baseline is an immutable reference to a persisted snapshot. Capturing a later
baseline creates another baseline record; previous snapshots, baselines, findings,
and analyst statuses remain queryable. Each submitted snapshot is persisted. No
finding is created when both deltas are empty; without a baseline the response
truthfully returns `baseline_required: true`. JSON formatting and object key ordering
do not change the normalized comparison. Scope narrowing or expansion is highlighted
when the previous/current resource patterns match for the same action and condition.
Narrowing is excluded from privilege-expansion scoring; expansions retain the
applicable wildcard/resource points. This is a syntactic pattern comparison, not a
proof of effective authorization.

## Rule-based risk

Risk scores added grants and selected changes, using fixed and returned rule contributions:

```text
5 base points + 5 per added grant (up to 10)
+30 wildcard action; +25 wildcard resource
+30 privileged IAM/role action; +25 secret/parameter read
+20 destructive action; +10 selected data-write action
+20 KMS decrypt; +10 sensitive resource name; +15 changed condition
+20 removed explicit Deny guardrail
```

The score is capped at 100. Severity is low below 30, medium from 30 to <60, high
from 60 to <85, critical at 85 and above. A new `*` action on `*` scores 95 before
other rules. Each finding persists rule IDs, points, explanation, potential impact
and remediation. Allow removals alone score zero and are not called security threats;
an added Deny scores zero. The result is a deterministic review heuristic, not a
calibrated probability, authorization impact, or AWS risk rating.

## Local API

Interactive OpenAPI docs: `http://127.0.0.1:8000/docs` while the local backend runs.

| Method / route | Contract |
|---|---|
| `GET /api/health` | Local DB health; existing compatibility health fields |
| `GET /api/dashboard` | Identity/finding counts, pending reviews, risk distribution, recent snapshots |
| `GET /api/identities` | `q`, `identity_type`, `page`, `size`; normalized inventory |
| `POST /api/identities` | Register operator-supplied local metadata; creates no cloud resource |
| `POST /api/identities/seed` | Idempotent local synthetic fixtures; explicitly no external calls |
| `GET /api/identities/{id}` | Identity, latest baseline/current comparison, snapshot history |
| `POST /api/identities/{id}/baseline` | Body `{"note":"..."}`; capture latest validated snapshot |
| `POST /api/identities/{id}/snapshots` | Body `{"label":"...","policy_document":{...}}`; validate, persist and compare |
| `GET /api/demo/scenarios` | Five synthetic scenarios, baseline/current policies, expected drift and risk |
| `POST /api/demo/scenarios/{scenario_id}/run` | Persist and execute a synthetic scenario |
| `POST /api/demo/reset` | Requires `{"confirm":"RESET_DEMO_SCENARIOS"}`; removes tagged scenario data only |
| `GET /api/findings` | `status`, `identity_id`, `page`, `size` |
| `GET /api/findings/{id}` | Finding, delta, risk score, and reasons |
| `PATCH /api/findings/{id}` | Body `{"status":"open\|approved\|dismissed\|resolved"}`; audited analyst state |
| `GET /api/findings/export` | `format=json` (default) or `format=csv` |

`422` indicates invalid policy/request shape, `404` an unknown identity/finding,
and `409` a missing prerequisite (e.g. capturing a baseline before any snapshot).
The `approved` status only records a local review decision; it does not change policy.
Scenario reset preserves audit logs and all non-scenario identities/history.

## Persistence and compatibility

SQLite is the active database. Default path is `runtime/aegiscloud.db`; override
with `AEGIS_DATABASE_URL`. Startup runs Alembic to `head`. The new migration is
additive. It does not wipe the runtime database or old SOC data.

Legacy telemetry/SOC endpoints, UI support components, event/incident tables, and ML
research code remain in the repository to avoid destructive removal and preserve
existing records. They are outside the current IAM UI. `AEGIS_SEED_DEMO` now defaults
to `false`; old synthetic telemetry is not silently added to a fresh IAM workspace.

## Phase 3 AWS, trust and CloudTrail path

```text
AWS provider chain/profile -> STS GetCallerIdentity -> read-only IAM paginator
  -> role metadata/trust/attached/inline/policy versions
  -> existing permission snapshot engine + dedicated trust snapshot engine
  -> additive SQLite collection/trust/CloudTrail tables
  -> AWS/trust/CloudTrail API routes -> React dashboard

CloudTrail JSON upload -> validated Records/event array parser
  -> normalized event records -> time/ARN/account/resource correlation
  -> possible related evidence; explicit no-causation labeling
```

AWS collection is optional and never writes an IAM resource. Source labels are
`SYNTHETIC`, `MOCKED`, `AWS-COLLECTED`, and `CLOUDTRAIL-UPLOAD`. Raw secret access
keys and session secrets are not accepted or persisted.

Alembic revision `0004` adds AWS connection metadata, collection runs, trust snapshots
and baselines, trust findings, CloudTrail events, and finding correlations. It does not
alter or delete legacy SOC/IAM records.

## Not implemented

Resource-policy/effective-permission evaluation and live CloudTrail monitoring remain
out of scope. AWS collection is implemented but real-account verification is dependent
on operator credentials and account permissions. Conditions remain syntactic, and trust
correlations are evidence matches rather than causation claims.
