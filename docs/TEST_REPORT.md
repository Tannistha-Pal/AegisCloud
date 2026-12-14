# Phase 2 IAM Drift Validation Report

Generated: 2026-12-14
Target: AegisCloud local IAM policy drift application

## Summary

| Tier | Result | Exit code | Evidence |
|---|---|---:|---|
| Startup | PASS | 0 | Isolated FastAPI and Vite servers started; `/api/health`, `/api/demo/scenarios`, dashboard and UI returned HTTP 200 |
| Backend integration | PASS | 0 | `.\.venv\Scripts\python.exe -m pytest -q`: 63 passed, 1 skipped |
| Frontend tests | PASS | 0 | `npm test`: 11 passed across 4 test files |
| TypeScript and production build | PASS | 0 | `npm run build`: TypeScript check and Vite production build succeeded |
| Live API / SQLite smoke | PASS | 0 | `.\.venv\Scripts\python.exe scripts\smoke.py http://127.0.0.1:18001` |
| Browser E2E | PASS | 0* | Integrated Playwright browser exercised all five scenarios, review status, reload, policy comparison and scoped reset |
| Phase 3 AWS/trust/CloudTrail backend | PASS | 0 | Final run `63 passed, 1 skipped`, including Botocore Stubber collection tests |
| Frontend Phase 3 build | PASS | 0 | TypeScript check and Vite production build succeeded |

`*` Browser automation actions completed without error; the integrated browser tool
does not emit a process exit code. The API smoke runner exited with code 0.

## Environment and test data

- Node.js: available, v22.18.0.
- Playwright Chromium: installation succeeded with `npx --yes playwright install chromium`.
- Docker: unavailable because the daemon did not respond. Docker was not required:
  backend tests and the live demonstration used isolated SQLite databases.
- Backend tests use temporary SQLite databases. The live smoke/demo ran on loopback
  port 18001 against a uniquely named temporary database, not
  `runtime/aegiscloud.db`.
- The existing runtime SOC database was checked read-only: events 240, incidents 36,
  detections 44, response actions 0, settings 1. IAM migration tests seeded legacy
  SOC rows at migration `0001`, applied revisions through `0003`, and verified those
  event, incident and detection rows remained.
- Existing Starlette/httpx test-client deprecation warning remains; it did not fail
  the suite. One optional training test was skipped because the optional `torch`
  dependency is not installed.

## Coverage and observed behavior

Backend coverage includes:

- Added `s3:GetObject`, `s3:PutObject`, `s3:DeleteObject`, `s3:*`, `Action: "*"`,
  `secretsmanager:GetSecretValue`, `iam:PassRole`, and `iam:AttachRolePolicy`.
- Allow removal, resource-scope expansion/reduction, statement/action modification,
  condition changes, multi-statement policies, action/resource array products,
  explicit Deny addition/removal, unsupported inputs, and formatting/case
  normalization.
- Five demo expected-outcome contracts, exact risk rules, unrelated-record-safe
  reset, status/dashboard behavior, persistence across app restart, and additive
  migration preservation of SOC rows.

Frontend coverage includes API-backed dashboard metrics, baseline/current comparison,
finding explanations/status, synthetic scenario labeling, and confirmation-gated
reset.

The browser demonstration ran all five scenarios against the real API and SQLite:

| Scenario | Observed result |
|---|---|
| Normal Payment-Service | No drift; risk 0, low |
| Payment-Service with expanded S3 access | One Allow added; risk 55, medium |
| Payment-Service with wildcard permissions | One Allow added; risk 75, high |
| Backup-Service with excessive privileges | One Allow added and one removed; risk 95, critical |
| Application identity with sensitive IAM permissions | Two Allows added; risk 100, critical |

The UI displayed findings and explanations. One finding was approved, the browser was
reloaded, and the API returned the approved status. Baseline/current policy comparison
showed both additions. The confirmation-gated reset removed 5 scenario identities,
10 snapshots and 4 findings while preserving four non-demo identities, one unrelated
finding, and audit history. A subsequent live smoke retested synthetic fixture
loading, baseline capture, changed snapshot, finding, risk reason, approval/resolution,
exports and malformed-policy rejection.

## Phase 3 mock validation

The automated backend suite uses Botocore Stubber and mocked collector-service inputs. Covered
behavior includes IAM role and policy collection, pagination, inline and attached
policies, trust-policy collection, missing credential handling, AWS collection
persistence, trust principal/account/service/wildcard/condition drift, CloudTrail JSON
parsing and upload, and possible trust-finding/CloudTrail correlation.

These tests are **MOCK TESTED ONLY**. No real AWS account or live credential chain was
used by the automated verification. No secret values are stored in SQLite or returned
by the AWS status/API responses.

## Phase 3 known limitations

- Live AWS account verification remains operator-dependent.
- CloudTrail import is file-based; no live CloudTrail ingestion or real-time monitor.
- Trust and permission conditions are compared syntactically, not authorization semantics.
- Correlations are evidence matches and explicitly do not prove causation.
- Resource policies and effective AWS permissions are not calculated.

## Verdict

**Overall: PASS for the synthetic/local IAM workflow.** This does not establish AWS
authorization correctness, production readiness, or compatibility with all IAM
policy language. Risk scores are deterministic heuristics; conditions and effective
permissions are not evaluated.
