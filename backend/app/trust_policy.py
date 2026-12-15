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


def _is_string_list(value):
    return isinstance(value, str) or (
        isinstance(value, list) and bool(value) and all(isinstance(item, str) for item in value)
    )


def normalize_trust_policy(document):
    if not isinstance(document, dict):
        raise TrustPolicyError("Trust policy must be a JSON object")
    unsupported = set(document) - {"Version", "Id", "Statement"}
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
    unsupported_constructs = []
    actions = set()
    conditions = []

    if unsupported:
        fields = sorted(unsupported)
        warnings.append("Unsupported top-level trust-policy field(s) preserved: " + ", ".join(fields))
        unsupported_constructs.append({
            "context": "document",
            "fields": fields,
            "values": {field: document[field] for field in fields},
        })

    for index, statement in enumerate(statements, 1):
        if not isinstance(statement, dict):
            raise TrustPolicyError(f"Statement {index} must be an object")
        allowed = {"Sid", "Effect", "Principal", "NotPrincipal", "Action", "NotAction", "Condition"}
        unsupported_fields = set(statement) - allowed
        if unsupported_fields:
            warnings.append(f"Statement {index}: unsupported construct(s): {', '.join(sorted(unsupported_fields))}")
        if "NotPrincipal" in statement or "NotAction" in statement:
            warnings.append(
                f"Statement {index}: NotPrincipal/NotAction is preserved but not safely expanded by drift normalization."
            )
            unsupported_fields.update({"NotPrincipal", "NotAction"} & set(statement))
        if statement.get("Effect") != "Allow":
            warnings.append(
                f"Statement {index}: non-Allow Effect is preserved but not interpreted for trust expansion."
            )
            unsupported_fields.add("Effect")
            unsupported_constructs.append({
                "context": "statement",
                "fields": sorted(unsupported_fields),
                "statement": statement,
            })
            statements_out.append({
                "sid": statement.get("Sid"),
                "effect": statement.get("Effect"),
                "unsupported_fields": {
                    field: statement[field] for field in sorted(unsupported_fields) if field in statement
                },
                "raw_statement": statement,
            })
            continue

        principal = statement.get("Principal")
        if principal is None:
            warnings.append(f"Statement {index}: no Principal is present.")
            unsupported_fields.add("Principal")
        elif isinstance(principal, str):
            principal_values = [principal]
        elif isinstance(principal, dict):
            principal_values = []
            for principal_type, values in principal.items():
                if not _is_string_list(values):
                    warnings.append(
                        f"Statement {index}: unsupported value for Principal type {principal_type}."
                    )
                    unsupported_fields.add("Principal")
                for value in _string_list(values):
                    principal_values.append(f"{principal_type}:{value}")
        else:
            warnings.append(f"Statement {index}: unsupported Principal construct was preserved.")
            unsupported_fields.add("Principal")
            principal_values = []

        for value in principal_values:
            principals.add(value)

        raw_actions = statement.get("Action")
        if "Action" not in statement and "NotAction" not in statement:
            warnings.append(f"Statement {index}: Action is missing.")
            unsupported_fields.add("Action")
        elif "Action" in statement and not _is_string_list(raw_actions):
            warnings.append(f"Statement {index}: unsupported Action value was preserved.")
            unsupported_fields.add("Action")
        statement_actions = _string_list(raw_actions)
        actions.update(action.lower() for action in statement_actions)
        condition = statement.get("Condition")
        if condition is not None:
            if not isinstance(condition, dict):
                warnings.append(f"Statement {index}: Condition is not a JSON object.")
                unsupported_fields.add("Condition")
            else:
                conditions.append({"sid": statement.get("Sid"), "condition": condition})

        if unsupported_fields:
            unsupported_constructs.append({
                "context": "statement",
                "fields": sorted(unsupported_fields),
                "statement": statement,
            })
        statements_out.append({
            "sid": statement.get("Sid"),
            "effect": statement.get("Effect"),
            "principal": principal,
            "action": statement.get("Action"),
            "not_principal": statement.get("NotPrincipal"),
            "not_action": statement.get("NotAction"),
            "condition": condition,
            "unsupported_fields": {
                field: statement[field] for field in sorted(unsupported_fields) if field in statement
            },
        })

    return {
        "principals": sorted(principals),
        "actions": sorted(actions),
        "conditions": conditions,
        "statements": statements_out,
        "warnings": sorted(set(warnings)),
        "unsupported_constructs": sorted(unsupported_constructs, key=_canonical),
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
    unsupported_changed = (
        _canonical(previous["unsupported_constructs"])
        != _canonical(current["unsupported_constructs"])
    )
    if unsupported_changed:
        rules.append("TRUST-UNSUPPORTED-CONSTRUCT")

    score = min(points, 100)
    level = "critical" if score >= 85 else "high" if score >= 60 else "medium" if score >= 30 else "low"
    explanations = []
    if added or removed:
        explanations.append(
            f"The trust policy changed across {len(added)} added and {len(removed)} removed normalized principals."
        )
    if unsupported_changed:
        explanations.append(
            "An unsupported trust-policy construct changed. Its exact value is preserved, "
            "but its authorization semantics were not evaluated."
        )
    if rules and not (added or removed or unsupported_changed):
        explanations.append("Trust-policy action or condition changes were detected; review the triggered rules.")
    if not explanations:
        explanations.append("No normalized trust-policy drift was detected.")

    impact = []
    if unsupported_changed:
        impact.append(
            "An unsupported trust-policy construct changed; manually assess its effect because its semantics "
            "were not evaluated."
        )
    if added or wildcard_added:
        impact.append("Additional assumption paths may broaden who or what can obtain the role's permissions.")
    elif removed and not unsupported_changed:
        impact.append("Trust relationship changes may reduce or alter approved assumption paths.")

    remediation = []
    if unsupported_changed:
        remediation.append(
            "Review the exact unsupported construct in both preserved policy documents before approving the change."
        )
    if added or removed or (rules and not unsupported_changed):
        remediation.append(
            "Review the exact principal and condition changes, remove unintended wildcard or external trust, "
            "and retain only explicitly required accounts and services."
        )
    if not remediation:
        remediation.append("No action is required unless the trust policy changes.")

    return {
        "drift_category": "trust-policy-drift" if (added or removed or rules) else "none",
        "previous_value": previous_document,
        "current_value": current_document,
        "added_principals": [classify_principal(value) for value in added],
        "removed_principals": [classify_principal(value) for value in removed],
        "triggered_rules": sorted(set(rules)),
        "risk_score": score,
        "risk_level": level,
        "explanation": " ".join(explanations),
        "potential_security_impact": " ".join(impact) or "No trust relationship change was detected.",
        "recommended_remediation": " ".join(remediation),
        "warnings": sorted(set(previous["warnings"] + current["warnings"])),
        "unsupported_constructs_changed": unsupported_changed,
        "previous_normalized": previous,
        "current_normalized": current,
    }


def trust_document_hash(document):
    canonical = json.dumps(document, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()
