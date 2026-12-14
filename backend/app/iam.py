"""Local IAM policy parsing, synthetic fixtures, drift comparison and projections.

This module compares declared identity-policy grants. It does not evaluate AWS
effective permissions, policy attachments, trust policies, explicit-deny precedence,
or condition semantics.
"""

import hashlib
import fnmatch
import json
import re
from datetime import timezone

from sqlalchemy import delete, func, select

from .db import DriftFinding, Identity, PolicyBaseline, PolicySnapshot
from .repository import identifier


class PolicyValidationError(ValueError):
    pass


def parse_policy(document):
    """Validate an identity policy and return normalized Allow/Deny grants."""
    if not isinstance(document, dict):
        raise PolicyValidationError("Policy document must be a JSON object")
    if set(document) - {"Version", "Id", "Statement"}:
        raise PolicyValidationError("Policy document contains unsupported top-level fields")
    if "Version" in document and not isinstance(document["Version"], str):
        raise PolicyValidationError("Version must be a string")
    if "Id" in document and not isinstance(document["Id"], str):
        raise PolicyValidationError("Id must be a string")
    try:
        encoded_document = json.dumps(document, separators=(",", ":"), ensure_ascii=False, allow_nan=False)
    except (TypeError, ValueError) as exc:
        raise PolicyValidationError("Policy document must contain JSON-compatible values") from exc
    if len(encoded_document.encode("utf-8")) > 64 * 1024:
        raise PolicyValidationError("Policy document exceeds 64 KiB")
    statements = document.get("Statement")
    if isinstance(statements, dict):
        statements = [statements]
    if not isinstance(statements, list) or not statements:
        raise PolicyValidationError("Statement must be a non-empty object or array")
    if len(statements) > 1000:
        raise PolicyValidationError("Policy contains too many statements")

    grants = set()
    denials = set()
    warnings = set()

    def string_list(value, field, index):
        values = [value] if isinstance(value, str) else value
        if not isinstance(values, list) or not values:
            raise PolicyValidationError(f"Statement {index}: {field} must be a string or non-empty array")
        if any(not isinstance(item, str) or not item.strip() for item in values):
            raise PolicyValidationError(f"Statement {index}: {field} entries must be non-empty strings")
        if len(values) > 500:
            raise PolicyValidationError(f"Statement {index}: {field} contains too many entries")
        return [item.strip() for item in values]

    for index, statement in enumerate(statements, 1):
        if not isinstance(statement, dict):
            raise PolicyValidationError(f"Statement {index} must be an object")
        unsupported = set(statement) - {"Sid", "Effect", "Action", "Resource", "Condition",
                                        "Principal", "NotPrincipal", "NotAction", "NotResource"}
        if unsupported:
            raise PolicyValidationError(
                f"Statement {index}: unsupported field(s): {', '.join(sorted(unsupported))}"
            )
        if "NotAction" in statement or "NotResource" in statement:
            raise PolicyValidationError(
                f"Statement {index}: NotAction/NotResource are unsupported; use explicit Action and Resource grants"
            )
        if "Principal" in statement or "NotPrincipal" in statement:
            raise PolicyValidationError(f"Statement {index}: principals are not supported in identity policies")
        effect = statement.get("Effect")
        if effect not in {"Allow", "Deny"}:
            raise PolicyValidationError(f"Statement {index}: Effect must be Allow or Deny")
        if "Action" not in statement:
            raise PolicyValidationError(f"Statement {index}: Action is required")
        actions = string_list(statement["Action"], "Action", index)
        if "Resource" not in statement:
            raise PolicyValidationError(f"Statement {index}: Resource is required")
        resources = string_list(statement["Resource"], "Resource", index)
        if len(actions) * len(resources) > 5000:
            raise PolicyValidationError(f"Statement {index}: Action/Resource combination is too large")
        if "Sid" in statement and not isinstance(statement["Sid"], str):
            raise PolicyValidationError(f"Statement {index}: Sid must be a string")
        if "Condition" in statement and not isinstance(statement["Condition"], dict):
            raise PolicyValidationError(f"Statement {index}: Condition must be an object")
        if statement.get("Condition"):
            warnings.add("Condition clauses are retained but not evaluated by this policy-grant comparison.")
        condition = statement.get("Condition") or None
        condition_key = _canonical(condition) if condition is not None else ""
        if effect == "Deny":
            warnings.add("Explicit Deny statements are validated but excluded; effective AWS permission evaluation is pending.")
            target = denials
        else:
            target = grants
        for action in actions:
            for resource in resources:
                target.add((action.lower(), resource, condition_key))
                if len(grants) + len(denials) > 10000:
                    raise PolicyValidationError("Policy produces more than 10,000 normalized grants")

    return _grant_list(grants), _grant_list(denials), sorted(warnings)


def _canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)


def _grant_list(keys):
    result = []
    for action, resource, condition_key in sorted(keys):
        grant = {"action": action, "resource": resource}
        if condition_key:
            grant["condition"] = json.loads(condition_key)
        result.append(grant)
    return result


def _grant_key(grant):
    condition = grant.get("condition")
    return (grant["action"].lower(), grant["resource"], _canonical(condition) if condition else "")


def _risk_reason(rule_id, title, points, explanation, impact, remediation):
    return {
        "rule_id": rule_id, "title": title, "points": points, "explanation": explanation,
        "potential_security_impact": impact, "recommended_remediation": remediation,
    }


def _risk(added, removed_permissions, added_denials, removed_denials, condition_changes):
    points = 0
    reasons = []
    if added:
        base = 5 + min(len(added), 10) * 5
        points += base
        reasons.append(_risk_reason(
            "IAM-ALLOW-ADDED", "New Allow grant", base,
            f"{len(added)} new declared Allow grant(s) were added.",
            "New access may expose or modify resources; actual authorization depends on AWS policy evaluation.",
            "Confirm each action/resource pair is required and constrain it to the narrowest resource and conditions.",
        ))

    actions = [item["action"] for item in added]
    resources = [item["resource"] for item in added]
    if any("*" in action for action in actions):
        points += 30
        reasons.append(_risk_reason(
            "IAM-WILDCARD-ACTION", "Wildcard action", 30,
            "A new grant uses a wildcard action.",
            "The identity may receive a broader set of operations than the named workload requires.",
            "Replace the wildcard with the smallest set of required actions.",
        ))
    if any("*" in resource for resource in resources):
        points += 25
        reasons.append(_risk_reason(
            "IAM-WILDCARD-RESOURCE", "Wildcard resource", 25,
            "A new grant uses a wildcard resource or resource pattern.",
            "The permission may apply across multiple resources rather than one intended target.",
            "Scope the grant to the exact account, resource, and path that the workload needs.",
        ))

    privileged = [action for action in actions if (
        action == "*" or action.startswith("iam:")
        and any(token in action for token in (
            "*", "passrole", "attach", "put", "create", "update", "delete", "detach"
        ))
        or action.startswith("sts:assumerole")
    )]
    if privileged:
        points += 30
        reasons.append(_risk_reason(
            "IAM-PRIVILEGED-ACTION", "Privileged IAM or role action", 30,
            "Sensitive permission-management or role-assumption capability was added: "
            + ", ".join(sorted(set(privileged))[:5]) + ".",
            "The identity may alter access controls or assume another role, increasing the impact of compromise.",
            "Remove the grant unless required; otherwise restrict the target role and trust path and review usage.",
        ))

    secret_actions = [action for action in actions if (
        action.startswith("secretsmanager:getsecretvalue")
        or action.startswith("ssm:getparameter")
    )]
    if secret_actions:
        points += 25
        reasons.append(_risk_reason(
            "IAM-SENSITIVE-SECRET-READ", "Secret or parameter read", 25,
            "A new action can retrieve secret material or parameter values.",
            "Credentials or application secrets could be exposed to this workload.",
            "Limit access to specific secret/parameter ARNs and rotate any credentials exposed during review.",
        ))

    destructive = [action for action in actions if (
        action in {"s3:deleteobject", "s3:deletebucket", "dynamodb:deleteitem"}
        or action.endswith(":delete*")
    )]
    if destructive:
        points += 20
        reasons.append(_risk_reason(
            "IAM-DESTRUCTIVE-WRITE", "Destructive resource action", 20,
            "A new permission can delete data or a resource.",
            "A compromised workload could cause data loss or service disruption.",
            "Prefer scoped write permissions; remove delete capability or require a separately controlled workflow.",
        ))

    write_actions = [action for action in actions if action in {
        "s3:putobject", "s3:putbucketpolicy", "s3:putbucketacl",
        "dynamodb:putitem", "sqs:sendmessage",
    }]
    if write_actions:
        points += 10
        reasons.append(_risk_reason(
            "IAM-DATA-WRITE", "Data write capability", 10,
            "A new permission can create or modify application data.",
            "Unexpected writes could alter stored records or application content.",
            "Limit write access to the required resource path and review any overwrite or retention behavior.",
        ))

    decrypt_actions = [action for action in actions if action == "kms:decrypt"]
    if decrypt_actions:
        points += 20
        reasons.append(_risk_reason(
            "IAM-KEY-DECRYPT", "Key decryption", 20,
            "A new permission can decrypt data with a KMS key.",
            "Encrypted data may become readable to the workload.",
            "Constrain this permission to the specific key and encryption context required.",
        ))

    sensitive_resources = [resource for resource in resources if re.search(
        r"secretsmanager|:kms:|(^|[/:\-])(prod|production|payment|payments)([/:\-*]|$)",
        resource, re.I,
    )]
    if sensitive_resources:
        points += 10
        reasons.append(_risk_reason(
            "IAM-SENSITIVE-RESOURCE", "Sensitive resource scope", 10,
            "A new grant targets a secret, key, production, or payment-related resource name.",
            "Exposure of this resource could affect credentials, protected data, or production workloads.",
            "Verify resource ownership and sensitivity, then narrow the target and add applicable conditions.",
        ))

    if condition_changes:
        points += 15
        reasons.append(_risk_reason(
            "IAM-CONDITION-CHANGED", "Policy condition changed", 15,
            f"{len(condition_changes)} grant(s) changed their condition.",
            "A changed condition may widen or narrow when a permission applies; this tool does not evaluate condition semantics.",
            "Review the old and new condition operators, keys, and values against the workload's required context.",
        ))

    if removed_denials:
        points += 20
        reasons.append(_risk_reason(
            "IAM-DENY-REMOVED", "Explicit Deny removed", 20,
            f"{len(removed_denials)} explicit Deny statement grant(s) were removed.",
            "Removing a deny guardrail may expose access allowed by other applicable policies; effective access is not evaluated here.",
            "Review other applicable policies and restore the Deny if it remains an intended guardrail.",
        ))

    if removed_permissions:
        reasons.append(_risk_reason(
            "IAM-ALLOW-REMOVED", "Allow grant removed", 0,
            f"{len(removed_permissions)} declared Allow grant(s) were removed; removal alone is not scored as a security threat.",
            "No privilege increase follows from these removed Allow grants; workload availability could be affected.",
            "Confirm the removal is intended and monitor the workload for access errors.",
        ))
    if not added and not removed_permissions and not added_denials and not removed_denials and not condition_changes:
        reasons.append(_risk_reason(
            "IAM-NO-DRIFT", "No permission drift", 0,
            "The normalized policies contain no permission changes.",
            "No declared Allow or Deny changes were detected.",
            "No action is required; continue monitoring future snapshots.",
        ))

    score = float(min(points, 100))
    level = "critical" if score >= 85 else "high" if score >= 60 else "medium" if score >= 30 else "low"
    return score, level, reasons


def compare_grants(baseline, current, baseline_denials=None, current_denials=None):
    old, new = {_grant_key(item) for item in baseline}, {_grant_key(item) for item in current}
    old_denials = {_grant_key(item) for item in (baseline_denials or [])}
    new_denials = {_grant_key(item) for item in (current_denials or [])}
    added = _grant_list(new - old)
    removed = _grant_list(old - new)
    added_denies = _grant_list(new_denials - old_denials)
    removed_denies = _grant_list(old_denials - new_denials)

    scope_reductions = []
    scope_expansions = []
    risk_added = []
    for candidate in added:
        related_removed = [
            previous for previous in removed
            if previous["action"] == candidate["action"]
            and _canonical(previous.get("condition") or {}) == _canonical(candidate.get("condition") or {})
            and previous["resource"] != candidate["resource"]
        ]
        narrowed_from = next((
            previous for previous in related_removed
            if fnmatch.fnmatchcase(candidate["resource"], previous["resource"])
        ), None)
        expanded_from = next((
            previous for previous in related_removed
            if fnmatch.fnmatchcase(previous["resource"], candidate["resource"])
        ), None)
        if narrowed_from:
            scope_reductions.append({"from": narrowed_from, "to": candidate})
        else:
            if expanded_from:
                scope_expansions.append({"from": expanded_from, "to": candidate})
            risk_added.append(candidate)

    condition_changes = [
        {"action": previous["action"], "resource": previous["resource"],
         "from": previous.get("condition"), "to": candidate.get("condition")}
        for previous in removed for candidate in added
        if previous["action"] == candidate["action"]
        and previous["resource"] == candidate["resource"]
        and previous.get("condition") != candidate.get("condition")
    ]
    risk_inputs = [{"action": item["action"], "resource": item["resource"],
                    "condition": item.get("condition")} for item in risk_added]
    risk, level, reasons = _risk(
        risk_inputs, removed, added_denies, removed_denies, condition_changes,
    )
    for item in scope_reductions:
        reasons.append(_risk_reason(
            "IAM-RESOURCE-SCOPE-REDUCED", "Resource scope reduced", 0,
            f"Resource scope narrowed from {item['from']['resource']} to {item['to']['resource']}.",
            "This is a declared scope reduction, not an identified privilege expansion.",
            "Confirm the narrower scope still supports the workload and monitor for access errors.",
        ))
    for item in scope_expansions:
        reasons.append(_risk_reason(
            "IAM-RESOURCE-SCOPE-EXPANDED", "Resource scope expanded", 0,
            f"Resource scope broadened from {item['from']['resource']} to {item['to']['resource']}.",
            "The declared grant now matches a broader resource pattern; effective AWS authorization is not evaluated.",
            "Narrow the resource pattern to the smallest required target and review the added actions.",
        ))
    for item in added_denies:
        reasons.append(_risk_reason(
            "IAM-DENY-ADDED", "Explicit Deny added", 0,
            f"An explicit Deny was added for {item['action']} on {item['resource']}.",
            "A Deny can restrict access granted elsewhere; this tool does not evaluate its effective AWS impact.",
            "Confirm the guardrail is intended and does not break required workload operations.",
        ))
    impacts = list(dict.fromkeys(reason["potential_security_impact"] for reason in reasons))
    remediations = list(dict.fromkeys(reason["recommended_remediation"] for reason in reasons))
    return {
        "added_permissions": added, "removed_permissions": removed,
        "added_denials": added_denies, "removed_denials": removed_denies,
        "scope_expansions": scope_expansions, "scope_reductions": scope_reductions,
        "condition_changes": condition_changes,
        "risk_score": risk, "risk_level": level, "triggered_rules": [reason["rule_id"] for reason in reasons],
        "risk_reason": " ".join(reason["explanation"] for reason in reasons),
        "potential_security_impact": " ".join(impacts),
        "recommended_remediation": " ".join(remediations),
        "reasons": reasons,
    }


def synthetic_fixtures():
    return [
        {
            "identity": {
                "id": "syn_role_api_runtime", "name": "api-runtime", "identity_type": "role",
                "account_id": "111122223333", "arn": "arn:aws:iam::111122223333:role/api-runtime",
                "environment": "production", "owner": "Platform",
                "data": {"description": "Synthetic API service role", "source": "synthetic fixture"},
            },
            "policy": {"Version": "2012-10-17", "Statement": [
                {"Effect": "Allow", "Action": ["logs:DescribeLogGroups", "logs:DescribeLogStreams"],
                 "Resource": "*"},
                {"Effect": "Allow", "Action": "logs:GetLogEvents",
                 "Resource": "arn:aws:logs:us-east-1:111122223333:log-group:/app/api:*"},
            ]},
        },
        {
            "identity": {
                "id": "syn_role_worker", "name": "queue-worker", "identity_type": "workload",
                "account_id": "111122223333", "arn": "arn:aws:iam::111122223333:role/queue-worker",
                "environment": "production", "owner": "Commerce",
                "data": {"description": "Synthetic asynchronous worker", "source": "synthetic fixture"},
            },
            "policy": {"Version": "2012-10-17", "Statement": [
                {"Effect": "Allow", "Action": ["sqs:ReceiveMessage", "sqs:DeleteMessage"],
                 "Resource": "arn:aws:sqs:us-east-1:111122223333:orders"},
            ]},
        },
        {
            "identity": {
                "id": "syn_role_backup", "name": "backup-writer", "identity_type": "role",
                "account_id": "111122223333", "arn": "arn:aws:iam::111122223333:role/backup-writer",
                "environment": "staging", "owner": "Data Platform",
                "data": {"description": "Synthetic backup workload", "source": "synthetic fixture"},
            },
            "policy": {"Version": "2012-10-17", "Statement": [
                {"Effect": "Allow", "Action": ["s3:PutObject", "s3:GetObject"],
                 "Resource": "arn:aws:s3:::example-backup/archive/*"},
            ]},
        },
        {
            "identity": {
                "id": "syn_user_auditor", "name": "read-only-auditor", "identity_type": "user",
                "account_id": "111122223333", "arn": "arn:aws:iam::111122223333:user/read-only-auditor",
                "environment": "shared", "owner": "Security",
                "data": {"description": "Synthetic audit identity", "source": "synthetic fixture"},
            },
            "policy": {"Version": "2012-10-17", "Statement": [
                {"Effect": "Allow", "Action": ["iam:ListRoles", "iam:GetAccountSummary"], "Resource": "*"},
            ]},
        },
    ]


def demo_scenarios():
    payment_resource = "arn:aws:s3:::payments-prod/invoices/*"
    payment_baseline = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "s3:GetObject", "Resource": payment_resource,
        "Condition": {"StringEquals": {"aws:PrincipalTag/service": "payment-service"}},
    }]}
    scenarios = [
        {
            "id": "normal-payment-service", "name": "Normal Payment-Service",
            "description": "Equivalent JSON formatting and statement shape produce no drift.",
            "identity": {"name": "Payment-Service", "identity_type": "workload",
                         "environment": "production", "owner": "Payments"},
            "baseline_policy": payment_baseline,
            "modified_policy": {"Statement": [{
                "Resource": payment_resource, "Condition": {
                    "StringEquals": {"aws:PrincipalTag/service": "payment-service"}},
                "Action": ["S3:GetObject"], "Effect": "Allow",
            }], "Version": "2012-10-17"},
            "expected": {"added_permissions": [], "removed_permissions": [],
                         "added_denials": [], "removed_denials": [], "risk_score": 0,
                         "risk_level": "low", "triggered_rules": ["IAM-NO-DRIFT"],
                         "explanation": "Formatting and object key order are not permission changes."},
        },
        {
            "id": "payment-s3-expanded", "name": "Payment-Service with expanded S3 access",
            "description": "Adds object write access while retaining narrowly scoped reads.",
            "identity": {"name": "Payment-Service", "identity_type": "workload",
                         "environment": "production", "owner": "Payments"},
            "baseline_policy": {"Version": "2012-10-17", "Statement": [{
                "Effect": "Allow", "Action": "s3:GetObject", "Resource": payment_resource,
            }]},
            "modified_policy": {"Version": "2012-10-17", "Statement": [
                {"Effect": "Allow", "Action": "s3:GetObject", "Resource": payment_resource},
                {"Effect": "Allow", "Action": "s3:PutObject", "Resource": payment_resource},
            ]},
            "expected": {"added_permissions": [{"action": "s3:putobject", "resource": payment_resource}],
                         "removed_permissions": [], "added_denials": [], "removed_denials": [],
                         "risk_score": 55, "risk_level": "medium",
                         "triggered_rules": ["IAM-ALLOW-ADDED", "IAM-WILDCARD-RESOURCE",
                                             "IAM-DATA-WRITE", "IAM-SENSITIVE-RESOURCE"],
                         "explanation": "Scoped write access to a production payment resource was added."},
        },
        {
            "id": "payment-s3-wildcard", "name": "Payment-Service with wildcard permissions",
            "description": "Adds wildcard S3 actions over the payment bucket.",
            "identity": {"name": "Payment-Service", "identity_type": "workload",
                         "environment": "production", "owner": "Payments"},
            "baseline_policy": {"Version": "2012-10-17", "Statement": [{
                "Effect": "Allow", "Action": "s3:GetObject", "Resource": payment_resource,
            }]},
            "modified_policy": {"Version": "2012-10-17", "Statement": [
                {"Effect": "Allow", "Action": "s3:GetObject", "Resource": payment_resource},
                {"Effect": "Allow", "Action": "s3:*", "Resource": "arn:aws:s3:::payments-prod/*"},
            ]},
            "expected": {"added_permissions": [
                {"action": "s3:*", "resource": "arn:aws:s3:::payments-prod/*"},
            ], "removed_permissions": [], "added_denials": [], "removed_denials": [],
                         "risk_score": 75, "risk_level": "high",
                         "triggered_rules": ["IAM-ALLOW-ADDED", "IAM-WILDCARD-ACTION",
                                             "IAM-WILDCARD-RESOURCE", "IAM-SENSITIVE-RESOURCE"],
                         "explanation": "Wildcard operations and resource scope increase the blast radius."},
        },
        {
            "id": "backup-excessive-privileges", "name": "Backup-Service with excessive privileges",
            "description": "Replaces scoped backup write access with unrestricted wildcard access.",
            "identity": {"name": "Backup-Service", "identity_type": "workload",
                         "environment": "production", "owner": "Data Platform"},
            "baseline_policy": {"Version": "2012-10-17", "Statement": [{
                "Effect": "Allow", "Action": "s3:PutObject",
                "Resource": "arn:aws:s3:::backup-prod/archive/*",
            }]},
            "modified_policy": {"Version": "2012-10-17", "Statement": [{
                "Effect": "Allow", "Action": "*", "Resource": "*",
            }]},
            "expected": {"added_permissions": [{"action": "*", "resource": "*"}],
                         "removed_permissions": [{"action": "s3:putobject",
                                                  "resource": "arn:aws:s3:::backup-prod/archive/*"}],
                         "added_denials": [], "removed_denials": [], "risk_score": 95,
                         "risk_level": "critical",
                         "triggered_rules": ["IAM-ALLOW-ADDED", "IAM-WILDCARD-ACTION",
                                             "IAM-WILDCARD-RESOURCE", "IAM-PRIVILEGED-ACTION",
                                             "IAM-ALLOW-REMOVED"],
                         "explanation": "Unrestricted actions and resources create a critical privilege expansion."},
        },
        {
            "id": "application-sensitive-iam", "name": "Application identity with sensitive IAM permissions",
            "description": "Adds secret retrieval and role-passing permissions to an application identity.",
            "identity": {"name": "Application-Service", "identity_type": "workload",
                         "environment": "production", "owner": "Application Platform"},
            "baseline_policy": {"Version": "2012-10-17", "Statement": [{
                "Effect": "Allow", "Action": "logs:PutLogEvents",
                "Resource": "arn:aws:logs:us-east-1:111122223333:log-group:/app/runtime:*",
            }]},
            "modified_policy": {"Version": "2012-10-17", "Statement": [
                {"Effect": "Allow", "Action": "logs:PutLogEvents",
                 "Resource": "arn:aws:logs:us-east-1:111122223333:log-group:/app/runtime:*"},
                {"Effect": "Allow", "Action": "secretsmanager:GetSecretValue",
                 "Resource": "arn:aws:secretsmanager:us-east-1:111122223333:secret:payments-prod/*"},
                {"Effect": "Allow", "Action": "iam:PassRole",
                 "Resource": "arn:aws:iam::111122223333:role/application-worker"},
            ]},
            "expected": {"added_permissions": [
                {"action": "iam:passrole", "resource": "arn:aws:iam::111122223333:role/application-worker"},
                {"action": "secretsmanager:getsecretvalue",
                 "resource": "arn:aws:secretsmanager:us-east-1:111122223333:secret:payments-prod/*"},
            ], "removed_permissions": [], "added_denials": [], "removed_denials": [],
                         "risk_score": 100, "risk_level": "critical",
                         "triggered_rules": ["IAM-ALLOW-ADDED", "IAM-WILDCARD-RESOURCE",
                                             "IAM-PRIVILEGED-ACTION", "IAM-SENSITIVE-SECRET-READ",
                                             "IAM-SENSITIVE-RESOURCE"],
                         "explanation": "Secret retrieval, role passing, and wildcard secret scope are sensitive."},
        },
    ]
    return scenarios


def run_demo_scenario(session, scenario_id):
    scenario = next((item for item in demo_scenarios() if item["id"] == scenario_id), None)
    if scenario is None:
        return None
    identity_id = identifier("demo")
    values = scenario["identity"]
    identity = Identity(
        id=identity_id, name=values["name"], identity_type=values["identity_type"],
        provider="synthetic", account_id="demo", arn=f"synthetic://identity/{identity_id}",
        environment=values["environment"], owner=values["owner"],
        data={"description": scenario["description"], "source": "synthetic scenario",
              "demo_scenario_id": scenario_id},
    )
    session.add(identity)
    session.flush()

    baseline_grants, baseline_denials, baseline_warnings = parse_policy(scenario["baseline_policy"])
    baseline_snapshot = _add_snapshot(
        session, identity_id, "Scenario baseline", scenario["baseline_policy"],
        baseline_grants, baseline_denials, baseline_warnings,
    )
    baseline = PolicyBaseline(
        id=identifier("base"), identity_id=identity_id, snapshot_id=baseline_snapshot.id,
        note=f"Synthetic baseline for {scenario['name']}",
    )
    session.add(baseline)
    session.flush()

    current_grants, current_denials, current_warnings = parse_policy(scenario["modified_policy"])
    current_snapshot = _add_snapshot(
        session, identity_id, "Scenario modified policy", scenario["modified_policy"],
        current_grants, current_denials, current_warnings,
    )
    comparison = compare_grants(
        baseline_grants, current_grants, baseline_denials, current_denials,
    )
    has_drift = any(comparison[key] for key in (
        "added_permissions", "removed_permissions", "added_denials", "removed_denials",
    ))
    finding = None
    if has_drift:
        finding_row = DriftFinding(
            id=identifier("drift"), identity_id=identity_id, baseline_id=baseline.id,
            snapshot_id=current_snapshot.id, added_permissions=comparison["added_permissions"],
            removed_permissions=comparison["removed_permissions"],
            added_denials=comparison["added_denials"], removed_denials=comparison["removed_denials"],
            risk_score=comparison["risk_score"], risk_level=comparison["risk_level"],
            reasons=comparison["reasons"],
        )
        session.add(finding_row)
        session.flush()
        finding = finding_dict(session, finding_row)
    return {
        "scenario": scenario, "identity": identity_dict(session, identity, include_comparison=True),
        "baseline_snapshot": snapshot_dict(baseline_snapshot),
        "current_snapshot": snapshot_dict(current_snapshot),
        "comparison": comparison, "finding": finding,
    }


def reset_demo_scenarios(session):
    scenario_identities = [
        row.id for row in session.scalars(select(Identity))
        if isinstance(row.data, dict) and row.data.get("demo_scenario_id")
    ]
    if not scenario_identities:
        return {"identities_removed": 0, "snapshots_removed": 0, "findings_removed": 0,
                "audit_history_preserved": True}
    identity_filter = DriftFinding.identity_id.in_(scenario_identities)
    findings_removed = session.scalar(
        select(func.count()).select_from(DriftFinding).where(identity_filter)
    ) or 0
    snapshots_removed = session.scalar(
        select(func.count()).select_from(PolicySnapshot).where(
            PolicySnapshot.identity_id.in_(scenario_identities)
        )
    ) or 0
    session.execute(delete(DriftFinding).where(identity_filter))
    session.execute(delete(PolicyBaseline).where(PolicyBaseline.identity_id.in_(scenario_identities)))
    session.execute(delete(PolicySnapshot).where(PolicySnapshot.identity_id.in_(scenario_identities)))
    session.execute(delete(Identity).where(Identity.id.in_(scenario_identities)))
    return {
        "identities_removed": len(scenario_identities), "snapshots_removed": snapshots_removed,
        "findings_removed": findings_removed, "audit_history_preserved": True,
    }


def _add_snapshot(session, identity_id, label, document, grants, denials, warnings):
    canonical = _canonical(document)
    snapshot = PolicySnapshot(
        id=identifier("pol"), identity_id=identity_id, label=label,
        policy_document=document, grants=grants, denials=denials, warnings=warnings,
        document_hash=hashlib.sha256(canonical.encode("utf-8")).hexdigest(),
    )
    session.add(snapshot)
    session.flush()
    return snapshot


def seed_synthetic_identities(session):
    created_identities = 0
    created_snapshots = 0
    for fixture in synthetic_fixtures():
        values = fixture["identity"]
        identity = session.get(Identity, values["id"])
        if identity is None:
            session.add(Identity(**values))
            created_identities += 1
            session.flush()
        if not session.scalar(select(PolicySnapshot.id).where(
                PolicySnapshot.identity_id == values["id"]).limit(1)):
            grants, denials, warnings = parse_policy(fixture["policy"])
            canonical = json.dumps(fixture["policy"], sort_keys=True, separators=(",", ":"))
            session.add(PolicySnapshot(
                id=identifier("pol"), identity_id=values["id"], label="Synthetic starting policy",
                policy_document=fixture["policy"], grants=grants, denials=denials, warnings=warnings,
                document_hash=hashlib.sha256(canonical.encode("utf-8")).hexdigest(),
            ))
            created_snapshots += 1
    session.commit()
    return {"created_identities": created_identities, "created_snapshots": created_snapshots,
            "fixture_count": len(synthetic_fixtures())}


def identity_dict(session, identity, include_comparison=False):
    snapshots = list(session.scalars(
        select(PolicySnapshot).where(PolicySnapshot.identity_id == identity.id)
        .order_by(PolicySnapshot.created_at.desc(), PolicySnapshot.id.desc())
    ))
    baseline = session.scalar(
        select(PolicyBaseline).where(PolicyBaseline.identity_id == identity.id)
        .order_by(PolicyBaseline.created_at.desc(), PolicyBaseline.id.desc()).limit(1)
    )
    result = {
        "id": identity.id, "name": identity.name, "identity_type": identity.identity_type,
        "provider": identity.provider, "account_id": identity.account_id, "arn": identity.arn,
        "environment": identity.environment, "owner": identity.owner, "created_at": _iso(identity.created_at),
        **identity.data,
        "snapshot_count": len(snapshots),
        "latest_snapshot": snapshot_dict(snapshots[0]) if snapshots else None,
        "baseline": baseline_dict(session, baseline) if baseline else None,
    }
    if include_comparison:
        baseline_snapshot = session.get(PolicySnapshot, baseline.snapshot_id) if baseline else None
        result["baseline_snapshot"] = snapshot_dict(baseline_snapshot) if baseline_snapshot else None
        result["baseline_comparison"] = (
            compare_grants(
                baseline_snapshot.grants, snapshots[0].grants,
                baseline_snapshot.denials or [], snapshots[0].denials or [],
            )
            if baseline_snapshot and snapshots else None
        )
    return result


def snapshot_dict(snapshot):
    return {
        "id": snapshot.id, "identity_id": snapshot.identity_id, "label": snapshot.label,
        "created_at": _iso(snapshot.created_at), "policy_document": snapshot.policy_document,
        "grants": snapshot.grants, "denials": snapshot.denials or [],
        "warnings": snapshot.warnings, "document_hash": snapshot.document_hash,
    }


def baseline_dict(session, baseline):
    snapshot = session.get(PolicySnapshot, baseline.snapshot_id)
    return {
        "id": baseline.id, "identity_id": baseline.identity_id, "snapshot_id": baseline.snapshot_id,
        "created_at": _iso(baseline.created_at), "note": baseline.note,
        "grant_count": len(snapshot.grants) if snapshot else 0,
    }


def finding_dict(session, finding):
    identity = session.get(Identity, finding.identity_id)
    baseline = session.get(PolicyBaseline, finding.baseline_id)
    snapshot = session.get(PolicySnapshot, finding.snapshot_id)
    reasons = finding.reasons or []
    impact = list(dict.fromkeys(
        reason.get("potential_security_impact", "") for reason in reasons
        if reason.get("potential_security_impact")
    ))
    remediation = list(dict.fromkeys(
        reason.get("recommended_remediation", "") for reason in reasons
        if reason.get("recommended_remediation")
    ))
    return {
        "id": finding.id, "identity_id": finding.identity_id,
        "identity_name": identity.name if identity else "Unknown identity",
        "baseline_id": finding.baseline_id, "snapshot_id": finding.snapshot_id,
        "baseline_at": _iso(baseline.created_at) if baseline else None,
        "snapshot_at": _iso(snapshot.created_at) if snapshot else None,
        "created_at": _iso(finding.created_at), "updated_at": _iso(finding.updated_at),
        "status": finding.status, "added_permissions": finding.added_permissions,
        "removed_permissions": finding.removed_permissions,
        "added_denials": finding.added_denials or [], "removed_denials": finding.removed_denials or [],
        "risk_score": finding.risk_score, "risk_level": finding.risk_level,
        "triggered_rules": [reason.get("rule_id") for reason in reasons],
        "risk_reason": " ".join(reason.get("explanation", "") for reason in reasons),
        "potential_security_impact": " ".join(impact),
        "recommended_remediation": " ".join(remediation),
        "reasons": reasons,
    }


def _iso(value):
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc).isoformat()
