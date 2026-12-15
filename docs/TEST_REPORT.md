# AegisCloud Release Validation Report

Generated: 2026-12-15

## Summary

| Tier | Result | Evidence |
|---|---|---|
| Backend tests | PASS | 77 passed, 1 skipped |
| Frontend tests | PASS | 14 passed across 4 test files |
| TypeScript and production build | PASS | `npm run build` with Vite 7.3.8 |
| Clean frontend install | PASS | `npm ci --legacy-peer-deps` |
| Python dependency audit | PASS | `pip-audit`: no known vulnerabilities |
| npm dependency audit | PASS | `npm audit --audit-level=high`: 0 vulnerabilities |
| Migration integrity | PASS | Additive migrations through `0006`; legacy SOC rows retained |
| Local startup | PASS | FastAPI and Vite started on loopback ports 8000/5173 |
| API smoke | PASS | Synthetic baseline, drift, finding, review, and export workflow |
| Git diff check | PASS | `git diff --check` |
| CI workflow | ADDED | Local equivalents pass; GitHub-hosted workflow has not been executed |
| Live AWS validation | BLOCKED | No authorized AWS account or credentials were provided |

The one skipped backend test is the optional PyTorch training test because the
optional CPU/CUDA dependency is unavailable. The existing Starlette/httpx test-client
deprecation warning remains non-failing.

## Backend coverage

- Permission policy parsing, normalization, Allow/Deny drift, scope, conditions,
  unsupported input, risk rules, baselines, findings, status, dashboard, export,
  scenario reset, persistence, and migration compatibility.
- Trust policy principals, accounts, services, wildcard, conditions, unsupported
  constructs, baselines, findings, and false-positive prevention.
- AWS role enumeration and selected-role collection.
- Attached managed policy collection and all-version enumeration.
- Default-version identification and URL-decoded policy documents.
- Historical managed-policy version persistence.
- Pagination, bounded retry, throttling, network timeout, AccessDenied,
  NoSuchEntity, malformed responses, complete/partial/failed status, and
  preservation of successful resources.
- CloudTrail JSON parsing, deterministic deduplication, incomplete records,
  malformed values, supported-event filtering, exact-resource correlation,
  delayed/out-of-order evidence, and no-causation explanations.
- CSV formula-prefix neutralization and sensitive CloudTrail field redaction.

## Frontend coverage

- API-backed dashboard and empty/error states.
- Permission baseline/current comparison and finding review.
- Synthetic scenario labeling and exact reset confirmation.
- Operator-supplied trust snapshot, baseline creation, and invalid JSON handling.
- AWS role enumeration, selected-role collection, role metadata, collection status,
  historical policy-version display, and collection errors.
- CloudTrail upload and incomplete-evidence indicators.
- Provenance labels and existing navigation.

## Integration and release checks

The isolated release smoke started both services on loopback, applied migrations
through `0006`, and completed the API smoke workflow against a disposable SQLite
database. The database was removed after verification.

The complete frontend dependency tree was reinstalled with `npm ci`. The final
frontend tests and production build passed with Vite 7.3.8 and Vitest 4.1.12.
Python and npm dependency audits returned no known vulnerabilities.

## Security review

The confirmed review finding was an account/time-only and substring-based
CloudTrail correlation that could fabricate evidence. It was fixed by requiring a
supported IAM mutation event and exact resource evidence, removing account-only
fallback, preserving incomplete fields, and labeling all matches as possible
evidence rather than causation.

Additional security hardening includes:

- Sensitive CloudTrail field redaction.
- Strict AWS region and role-name request validation.
- Bounded AWS connect/read timeouts and retry attempts.
- Safe AWS error responses without raw exception details.
- CSV formula-prefix neutralization.
- Loopback-only host/origin/trusted-host controls.

## Known limitations

- No live AWS account was used; AWS behavior is validated through mocks only.
- No effective AWS permission or condition-language evaluation.
- No resource-policy, SCP, permission-boundary, or cross-account authorization model.
- CloudTrail ingestion is file-based, not live.
- Correlations are evidence matches and do not prove causation.
- Authentication and authorization remain outside the current single-device scope.

## Verdict

The achievable local, mocked, security, documentation, CI, and release-readiness
work is complete and validated. Live AWS validation and public deployment remain
blocked by external credentials and authentication/authorization design.
