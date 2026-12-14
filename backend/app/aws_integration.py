"""AWS collection persistence and trust/CloudTrail integration helpers."""

import hashlib
import json
from datetime import timedelta

from sqlalchemy import select

from .db import (
    CloudTrailEvent, DriftFinding, FindingCloudTrailCorrelation, Identity, PolicyBaseline,
    PolicySnapshot, TrustDriftFinding, TrustPolicyBaseline, TrustPolicySnapshot,
)
from .iam import PolicyValidationError, compare_grants, parse_policy
from .repository import identifier
from .trust_policy import TrustPolicyError, compare_trust_policies, normalize_trust_policy, trust_document_hash


def merge_identity_policy_documents(role):
    statements = []
    for policy in role["attached_managed_policies"] + role["inline_policies"]:
        document = policy["document"]
        values = document.get("Statement", [])
        if isinstance(values, dict):
            values = [values]
        if isinstance(values, list):
            statements.extend(values)
    return {"Version": "2012-10-17", "Statement": statements} if statements else {
        "Version": "2012-10-17", "Statement": [],
    }


def persist_role_collection(session, run_id, role, source="aws-collected"):
    stable = "aws_" + hashlib.sha256(role["arn"].encode("utf-8")).hexdigest()[:24]
    identity = session.get(Identity, stable)
    if not identity:
        identity = Identity(
            id=stable,
            name=role["name"],
            identity_type="role",
            provider="aws",
            account_id=(role["arn"].split(":")[4] if len(role["arn"].split(":")) > 4 else "unknown"),
            arn=role["arn"],
            environment="aws",
            owner="",
            data={
                "description": "Role configuration collected read-only from AWS IAM",
                "source": source,
                "role_id": role.get("role_id"),
                "path": role.get("path"),
                "tags": role.get("tags", []),
                "permissions_boundary": role.get("permissions_boundary"),
            },
        )
        session.add(identity)
        session.flush()
    else:
        identity.data = {
            **(identity.data or {}),
            "source": source,
            "role_id": role.get("role_id"),
            "path": role.get("path"),
            "tags": role.get("tags", []),
            "permissions_boundary": role.get("permissions_boundary"),
        }

    policy_document = merge_identity_policy_documents(role)
    try:
        grants, denials, warnings = parse_policy(policy_document)
    except PolicyValidationError as exc:
        grants, denials, warnings = [], [], [str(exc)]

    canonical = json.dumps(policy_document, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)
    policy_snapshot = PolicySnapshot(
        id=identifier("pol"),
        identity_id=identity.id,
        label=f"AWS role collection",
        policy_document=policy_document,
        grants=grants,
        denials=denials,
        warnings=warnings,
        document_hash=hashlib.sha256(canonical.encode("utf-8")).hexdigest(),
    )
    session.add(policy_snapshot)
    session.flush()

    permission_finding = None
    permission_baseline = session.scalar(
        select(PolicyBaseline).where(PolicyBaseline.identity_id == identity.id)
        .order_by(PolicyBaseline.created_at.desc(), PolicyBaseline.id.desc()).limit(1)
    )
    if permission_baseline:
        baseline_snapshot = session.get(PolicySnapshot, permission_baseline.snapshot_id)
        comparison = compare_grants(
            baseline_snapshot.grants or [], grants,
            baseline_snapshot.denials or [], denials,
        )
        if any(comparison[key] for key in (
            "added_permissions", "removed_permissions", "added_denials", "removed_denials",
        )):
            permission_finding = DriftFinding(
                id=identifier("drift"),
                identity_id=identity.id,
                baseline_id=permission_baseline.id,
                snapshot_id=policy_snapshot.id,
                added_permissions=comparison["added_permissions"],
                removed_permissions=comparison["removed_permissions"],
                added_denials=comparison["added_denials"],
                removed_denials=comparison["removed_denials"],
                risk_score=comparison["risk_score"],
                risk_level=comparison["risk_level"],
                reasons=comparison["reasons"],
            )
            session.add(permission_finding)
            session.flush()

    trust_document = role["trust_policy"]
    try:
        normalized = normalize_trust_policy(trust_document)
    except TrustPolicyError as exc:
        normalized = {"principals": [], "actions": [], "conditions": [], "statements": [], "warnings": [str(exc)]}

    trust_snapshot = TrustPolicySnapshot(
        id=identifier("trust"),
        identity_id=identity.id,
        source=source,
        collection_run_id=run_id,
        trust_policy=trust_document,
        normalized_principals=normalized["principals"],
        warnings=normalized["warnings"],
        document_hash=trust_document_hash(trust_document),
    )
    session.add(trust_snapshot)
    session.flush()

    trust_finding = None
    trust_baseline = session.scalar(
        select(TrustPolicyBaseline).where(TrustPolicyBaseline.identity_id == identity.id)
        .order_by(TrustPolicyBaseline.created_at.desc(), TrustPolicyBaseline.id.desc()).limit(1)
    )
    if trust_baseline:
        previous = session.get(TrustPolicySnapshot, trust_baseline.snapshot_id)
        comparison = compare_trust_policies(previous.trust_policy, trust_document)
        if comparison["drift_category"] != "none":
            trust_finding = TrustDriftFinding(
                id=identifier("t-drift"),
                identity_id=identity.id,
                baseline_id=trust_baseline.id,
                snapshot_id=trust_snapshot.id,
                drift_category=comparison["drift_category"],
                previous_value=comparison["previous_value"],
                current_value=comparison["current_value"],
                added_principals=comparison["added_principals"],
                removed_principals=comparison["removed_principals"],
                triggered_rules=comparison["triggered_rules"],
                risk_score=comparison["risk_score"],
                risk_level=comparison["risk_level"],
                explanation=comparison["explanation"],
                potential_security_impact=comparison["potential_security_impact"],
                recommended_remediation=comparison["recommended_remediation"],
                source=source,
            )
            session.add(trust_finding)
            session.flush()

    return {
        "identity_id": identity.id,
        "policy_snapshot_id": policy_snapshot.id,
        "trust_snapshot_id": trust_snapshot.id,
        "permission_finding_id": permission_finding.id if permission_finding else None,
        "trust_finding_id": trust_finding.id if trust_finding else None,
    }


def persist_cloudtrail_event(session, extracted):
    existing = None
    if extracted["event_id"]:
        existing = session.scalar(select(CloudTrailEvent).where(
            CloudTrailEvent.event_id == extracted["event_id"]
        ).limit(1))
    if existing:
        return existing, False
    event = CloudTrailEvent(
        id=extracted["id"],
        event_id=extracted["event_id"],
        event_name=extracted["event_name"],
        event_time=extracted["event_time"],
        actor_arn=extracted["actor_arn"],
        actor_type=extracted["actor_type"],
        aws_account_id=extracted["aws_account_id"],
        target_resource=extracted["target_resource"],
        source_ip=extracted["source_ip"],
        request_parameters=extracted["request_parameters"],
        policy_information=extracted["policy_information"],
        raw_event=extracted["raw_event"],
        source="cloudtrail-upload",
    )
    session.add(event)
    session.flush()
    correlate_cloudtrail_event(session, event)
    return event, True


def correlate_cloudtrail_event(session, event):
    window_start = event.event_time - timedelta(hours=24)
    window_end = event.event_time + timedelta(hours=24)

    for finding in session.scalars(select(TrustDriftFinding).where(
        TrustDriftFinding.created_at >= window_start,
        TrustDriftFinding.created_at <= window_end,
    )):
        identity = session.get(Identity, finding.identity_id)
        if not identity:
            continue
        match = _identity_event_match(identity, event)
        if match:
            existing = session.scalar(select(FindingCloudTrailCorrelation).where(
                FindingCloudTrailCorrelation.trust_finding_id == finding.id,
                FindingCloudTrailCorrelation.cloudtrail_event_id == event.id,
            ))
            if not existing:
                session.add(FindingCloudTrailCorrelation(
                    id=identifier("corr"),
                    trust_finding_id=finding.id,
                    cloudtrail_event_id=event.id,
                    match_type=match["match_type"],
                    confidence=match["confidence"],
                    explanation=match["explanation"] + " This is possible evidence correlation, not proof of causation.",
                ))

    for finding in session.scalars(select(DriftFinding).where(
        DriftFinding.created_at >= window_start,
        DriftFinding.created_at <= window_end,
    )):
        identity = session.get(Identity, finding.identity_id)
        if not identity:
            continue
        match = _identity_event_match(identity, event)
        if match:
            existing = session.scalar(select(FindingCloudTrailCorrelation).where(
                FindingCloudTrailCorrelation.finding_id == finding.id,
                FindingCloudTrailCorrelation.cloudtrail_event_id == event.id,
            ))
            if not existing:
                session.add(FindingCloudTrailCorrelation(
                    id=identifier("corr"),
                    finding_id=finding.id,
                    cloudtrail_event_id=event.id,
                    match_type=match["match_type"],
                    confidence=match["confidence"],
                    explanation=match["explanation"] + " This is possible evidence correlation, not proof of causation.",
                ))


def _identity_event_match(identity, event):
    target = (event.target_resource or "").lower()
    name = identity.name.lower()
    arn = identity.arn.lower()
    if target and (target == arn or target == name or name in target or target in arn):
        return {
            "match_type": "identity-or-resource-arn",
            "confidence": "high",
            "explanation": "The uploaded event targets a resource matching the identity name or ARN.",
        }
    if event.aws_account_id and identity.account_id and event.aws_account_id == identity.account_id:
        return {
            "match_type": "account-and-time-window",
            "confidence": "low",
            "explanation": "The event account matches the finding account and falls within a 24-hour correlation window.",
        }
    return None
