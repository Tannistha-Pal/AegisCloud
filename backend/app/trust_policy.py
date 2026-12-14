"""Normalization and deterministic drift analysis for IAM role trust policies."""

import hashlib
import json


class TrustPolicyError(ValueError):
    pass


def _canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)


def _string_list(value):
    if isinstance(value, str):
        return [value]
    if isinstance(value, list):
        return [item for item in value if isinstance(item, str)]
    return []


def normalize_trust_policy(document):
    if not isinstance(document, dict):
        raise TrustPolicyError("Trust policy must be a JSON object")
    unsupported = set(document) - {"Version", "Id", "Statement"}
    if unsupported:
        raise TrustPolicyError("Unsupported top-level trust-policy field(s): " + ", ".join(sorted(unsupported)))
    statements = document.get("Statement")
    if isinstance(statements, dict):
        statements = [statements]
    if not isinstance(statements, list) or not statements:
        raise TrustPolicyError("Statement must be a non-empty object or array")
    if len(statements) > 1000:
        raise TrustPolicyError("Trust policy contains too many statements")

    principals = set()
    statements_out = []
    warnings = []
    actions = set()
    conditions = []

    for index, statement in enumerate(statements, 1):
        if not isinstance(statement, dict):
            raise TrustPolicyError(f"Statement {index} must be an object")
        allowed = {"Sid", "Effect", "Principal", "NotPrincipal", "Action", "NotAction", "Condition"}
        unsupported_fields = set(statement) - allowed
        if unsupported_fields:
            warnings.append(f"Statement {index}: unsupported construct(s): {', '.join(sorted(unsupported_fields))}")
            continue
        if "NotPrincipal" in statement or "NotAction" in statement:
            warnings.append(
                f"Statement {index}: NotPrincipal/NotAction is preserved but not safely expanded by drift normalization."
            )
        if statement.get("Effect") != "Allow":
            continue

        principal = statement.get("Principal")
        if principal is None:
            warnings.append(f"Statement {index}: no Principal is present.")
        elif isinstance(principal, str):
            principal_values = [principal]
        elif isinstance(principal, dict):
            principal_values = []
            for principal_type, values in principal.items():
                for value in _string_list(values):
                    principal_values.append(f"{principal_type}:{value}")
        else:
            warnings.append(f"Statement {index}: unsupported Principal construct was preserved.")
            principal_values = []

        for value in principal_values:
            principals.add(value)

        statement_actions = _string_list(statement.get("Action"))
        actions.update(action.lower() for action in statement_actions)
        condition = statement.get("Condition")
        if condition is not None:
            if not isinstance(condition, dict):
                warnings.append(f"Statement {index}: Condition is not a JSON object.")
            else:
                conditions.append({"sid": statement.get("Sid"), "condition": condition})

        statements_out.append({
            "sid": statement.get("Sid"),
            "effect": statement.get("Effect"),
            "principal": principal,
            "action": statement.get("Action"),
            "not_principal": statement.get("NotPrincipal"),
            "not_action": statement.get("NotAction"),
            "condition": condition,
        })

    return {
        "principals": sorted(principals),
        "actions": sorted(actions),
        "conditions": conditions,
        "statements": statements_out,
        "warnings": sorted(set(warnings)),
    }


def classify_principal(principal: str) -> dict:
    if principal == "*" or principal.endswith(":*"):
        kind = "wildcard"
    elif principal.startswith("AWS:"):
        value = principal[4:]
        kind = "aws-account" if value.isdigit() and len(value) == 12 else "aws-principal"
    elif principal.startswith("Service:"):
        kind = "service"
    elif principal.startswith("Federated:"):
        kind = "federated"
    elif principal.startswith("CanonicalUser:"):
        kind = "canonical-user"
    else:
        kind = "other"
    return {"value": principal, "kind": kind}


def compare_trust_policies(previous_document, current_document):
    previous = normalize_trust_policy(previous_document)
    current = normalize_trust_policy(current_document)
    previous_principals = set(previous["principals"])
    current_principals = set(current["principals"])
    added = sorted(current_principals - previous_principals)
    removed = sorted(previous_principals - current_principals)

    points = 0
    rules = []
    if added:
        points += 20
        rules.append("TRUST-PRINCIPAL-ADDED")
    if removed:
        rules.append("TRUST-PRINCIPAL-REMOVED")
    wildcard_added = [value for value in added if value == "*" or value.endswith(":*")]
    if wildcard_added:
        points += 45
        rules.append("TRUST-WILDCARD-PRINCIPAL")
    previous_accounts = {
        value[4:] for value in previous_principals if value.startswith("AWS:")
    }
    current_accounts = {
        value[4:] for value in current_principals if value.startswith("AWS:")
    }
    if previous_accounts != current_accounts:
        points += 25
        rules.append("TRUST-AWS-ACCOUNT-CHANGED")
    previous_services = {
        value[8:] for value in previous_principals if value.startswith("Service:")
    }
    current_services = {
        value[8:] for value in current_principals if value.startswith("Service:")
    }
    if previous_services != current_services:
        points += 10
        rules.append("TRUST-SERVICE-PRINCIPAL-CHANGED")

    assume_actions_changed = (
        "sts:assumerole" in previous["actions"] or "sts:assumerole" in current["actions"]
    ) and previous["actions"] != current["actions"]
    if assume_actions_changed:
        points += 10
        rules.append("TRUST-ASSUME-ROLE-ACTION-CHANGED")

    previous_conditions = _canonical(previous["conditions"])
    current_conditions = _canonical(current["conditions"])
    if previous_conditions != current_conditions:
        points += 15
        rules.append("TRUST-CONDITION-CHANGED")
    if previous["warnings"] or current["warnings"]:
        rules.append("TRUST-UNSUPPORTED-CONSTRUCT")

    score = min(points, 100)
    level = "critical" if score >= 85 else "high" if score >= 60 else "medium" if score >= 30 else "low"
    return {
        "drift_category": "trust-policy-drift" if (added or removed or rules) else "none",
        "previous_value": previous_document,
        "current_value": current_document,
        "added_principals": [classify_principal(value) for value in added],
        "removed_principals": [classify_principal(value) for value in removed],
        "triggered_rules": sorted(set(rules)),
        "risk_score": score,
        "risk_level": level,
        "explanation": (
            f"The trust policy changed across {len(added)} added and {len(removed)} removed normalized principals."
            if (added or removed or previous["warnings"] or current["warnings"])
            else "No normalized trust-principal or condition drift was detected."
        ),
        "potential_security_impact": (
            "Additional assumption paths may broaden who or what can obtain the role's permissions."
            if added or wildcard_added
            else "Trust relationship changes may reduce or alter approved assumption paths."
        ),
        "recommended_remediation": (
            "Review the exact principal and condition changes, remove unintended wildcard or external trust, "
            "and retain only explicitly required accounts and services."
        ),
        "previous_normalized": previous,
        "current_normalized": current,
    }


def trust_document_hash(document):
    canonical = json.dumps(document, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()
