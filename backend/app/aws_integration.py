"""AWS collection persistence and trust/CloudTrail integration helpers."""

import hashlib
import json
from datetime import datetime, timedelta, timezone

from sqlalchemy import select

from .db import (
    AWSManagedPolicyVersion, CloudTrailEvent, DriftFinding, FindingCloudTrailCorrelation,
    Identity, PolicyBaseline, PolicySnapshot, TrustDriftFinding, TrustPolicyBaseline,
    TrustPolicySnapshot,
)
from .iam import PolicyValidationError, compare_grants, parse_policy
from .repository import identifier
from .trust_policy import TrustPolicyError, compare_trust_policies, normalize_trust_policy, trust_document_hash
from .cloudtrail import PRIORITY_EVENTS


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
                "managed_policy_arns": [
                    policy["arn"] for policy in role.get("attached_managed_policies", [])
                ],
                "inline_policy_names": [
                    policy["name"] for policy in role.get("inline_policies", [])
                ],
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
            "managed_policy_arns": [
                policy["arn"] for policy in role.get("attached_managed_policies", [])
            ],
            "inline_policy_names": [
                policy["name"] for policy in role.get("inline_policies", [])
            ],
        }

    collection_errors = role.get("_collection_errors", [])
    policy_document = merge_identity_policy_documents(role)
    try:
        grants, denials, warnings = parse_policy(policy_document)
    except PolicyValidationError as exc:
        grants, denials, warnings = [], [], [str(exc)]
    if collection_errors:
        warnings.append(
            "This snapshot is incomplete because one or more AWS resources could not be collected."
        )

    canonical = json.dumps(policy_document, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)
    policy_snapshot = PolicySnapshot(
        id=identifier("pol"),
        identity_id=identity.id,
        label="AWS role collection (partial)" if collection_errors else "AWS role collection",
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
    if permission_baseline and not collection_errors:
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
            correlate_finding(session, permission_finding, "permission")

    for policy in role.get("attached_managed_policies", []):
        for version in policy.get("versions", []):
            document = version["document"]
            canonical = json.dumps(
                document,
                sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=False,
                allow_nan=False,
            )
            session.add(AWSManagedPolicyVersion(
                id=identifier("pver"),
                collection_run_id=run_id,
                account_id=(role["arn"].split(":")[4] if len(role["arn"].split(":")) > 4 else None),
                region=role.get("region", "us-east-1"),
                role_arn=role["arn"],
                policy_name=policy["name"],
                policy_arn=policy["arn"],
                version_id=version["version_id"],
                is_default=version["is_default"],
                create_date=(
                    datetime.fromisoformat(version["create_date"])
                    if version.get("create_date")
                    else None
                ),
                document=document,
                document_hash=hashlib.sha256(canonical.encode("utf-8")).hexdigest(),
            ))

    trust_document = role.get("trust_policy")
    try:
        normalized = normalize_trust_policy(trust_document) if trust_document is not None else None
    except TrustPolicyError as exc:
        normalized = {"principals": [], "actions": [], "conditions": [], "statements": [], "warnings": [str(exc)]}

    trust_snapshot = None
    if normalized is not None:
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
    if trust_baseline and trust_snapshot and not collection_errors:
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
            correlate_finding(session, trust_finding, "trust")

    return {
        "identity_id": identity.id,
        "policy_snapshot_id": policy_snapshot.id,
        "trust_snapshot_id": trust_snapshot.id if trust_snapshot else None,
        "permission_finding_id": permission_finding.id if permission_finding else None,
        "trust_finding_id": trust_finding.id if trust_finding else None,
    }


def persist_cloudtrail_event(session, extracted):
    existing = session.get(CloudTrailEvent, extracted["id"])
    if extracted["event_id"]:
        existing = existing or session.scalar(select(CloudTrailEvent).where(
            CloudTrailEvent.event_id == extracted["event_id"]
        ).limit(1))
    if existing:
        correlate_cloudtrail_event(session, existing)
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
        validation_status=extracted["validation_status"],
        missing_fields=extracted["missing_fields"],
        warnings=extracted["warnings"],
    )
    session.add(event)
    session.flush()
    correlate_cloudtrail_event(session, event)
    return event, True


def correlate_cloudtrail_event(session, event):
    if event.event_name not in PRIORITY_EVENTS:
        return

    for finding in session.scalars(select(TrustDriftFinding)):
        identity = session.get(Identity, finding.identity_id)
        if not identity:
            continue
        match = _identity_event_match(session, identity, event, finding, "trust")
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

    for finding in session.scalars(select(DriftFinding)):
        identity = session.get(Identity, finding.identity_id)
        if not identity:
            continue
        match = _identity_event_match(session, identity, event, finding, "permission")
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


def correlate_finding(session, finding, finding_type):
    if finding_type == "trust":
        snapshot = session.get(TrustPolicySnapshot, finding.snapshot_id)
    else:
        snapshot = session.get(PolicySnapshot, finding.snapshot_id)
    if not snapshot:
        return
    identity = session.get(Identity, finding.identity_id)
    if not identity:
        return
    for event in session.scalars(
        select(CloudTrailEvent).where(CloudTrailEvent.event_name.in_(PRIORITY_EVENTS))
    ):
        match = _identity_event_match(session, identity, event, finding, finding_type, snapshot)
        if not match:
            continue
        if finding_type == "trust":
            existing = session.scalar(select(FindingCloudTrailCorrelation).where(
                FindingCloudTrailCorrelation.trust_finding_id == finding.id,
                FindingCloudTrailCorrelation.cloudtrail_event_id == event.id,
            ))
        else:
            existing = session.scalar(select(FindingCloudTrailCorrelation).where(
                FindingCloudTrailCorrelation.finding_id == finding.id,
                FindingCloudTrailCorrelation.cloudtrail_event_id == event.id,
            ))
        if existing:
            continue
        session.add(FindingCloudTrailCorrelation(
            id=identifier("corr"),
            trust_finding_id=finding.id if finding_type == "trust" else None,
            finding_id=finding.id if finding_type == "permission" else None,
            cloudtrail_event_id=event.id,
            match_type=match["match_type"],
            confidence=match["confidence"],
            explanation=match["explanation"],
        ))


def _identity_event_match(session, identity, event, finding, finding_type, snapshot=None):
    if finding_type == "trust" and event.event_name != "UpdateAssumeRolePolicy":
        return None
    if finding_type == "permission" and event.event_name == "UpdateAssumeRolePolicy":
        return None
    if event.aws_account_id and identity.account_id and event.aws_account_id != identity.account_id:
        return None

    target = (event.target_resource or "").lower()
    name = identity.name.lower()
    arn = identity.arn.lower()
    managed_policy_arns = {
        str(value).lower()
        for value in (identity.data or {}).get("managed_policy_arns", [])
        if value
    }
    params = event.request_parameters or {}
    role_name = str(params.get("roleName") or params.get("RoleName") or "").lower()
    exact_resource = target == arn or target == name or (
        role_name == name and bool(event.aws_account_id)
    ) or target in managed_policy_arns
    if not exact_resource:
        return None

    if snapshot is None:
        snapshot = session.get(
            TrustPolicySnapshot if finding_type == "trust" else PolicySnapshot,
            finding.snapshot_id,
        )
    time_match = True
    if event.event_time and snapshot:
        snapshot_time = snapshot.created_at
        event_time = event.event_time
        if snapshot_time.tzinfo is None:
            snapshot_time = snapshot_time.replace(tzinfo=timezone.utc)
        if event_time.tzinfo is None:
            event_time = event_time.replace(tzinfo=timezone.utc)
        window_start = snapshot_time - timedelta(days=7)
        window_end = snapshot_time + timedelta(days=7)
        time_match = window_start <= event_time <= window_end
    if event.event_time and not time_match:
        return None

    actor = event.actor_arn or "unknown actor"
    timestamp = event.event_time.isoformat() if event.event_time else "unavailable"
    resource = event.target_resource or "unavailable"
    confidence = "high" if event.event_time and event.aws_account_id else "medium"
    return {
        "match_type": "exact-resource-and-supported-event",
        "confidence": confidence,
        "explanation": (
            f"{event.event_name} affected {resource}. "
            f"Actor: {actor}. Event time: {timestamp}. "
            f"The event matched the identity's exact ARN/name or an attached policy ARN "
            f"and is relevant to this {finding_type} finding. "
            f"Missing information: "
            f"{'event timestamp; ' if event.event_time is None else ''}"
            f"{'AWS account; ' if event.aws_account_id is None else ''}"
            f"{'actor identity' if event.actor_arn is None else 'none'}."
            " This is possible evidence correlation, not proof of causation."
        ),
    }
