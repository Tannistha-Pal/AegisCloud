"""Initial CloudTrail JSON upload parsing and correlation helpers."""

import json
import hashlib
import re
from datetime import datetime, timedelta, timezone


PRIORITY_EVENTS = {
    "AttachRolePolicy", "DetachRolePolicy", "PutRolePolicy", "DeleteRolePolicy",
    "UpdateAssumeRolePolicy", "CreatePolicyVersion", "SetDefaultPolicyVersion",
    "DeletePolicyVersion",
}

_SENSITIVE_FIELD = re.compile(
    r"(?:password|secret|token|authorization|credential|session[_-]?key)",
    re.IGNORECASE,
)


def _sanitize_value(value):
    if isinstance(value, dict):
        return {
            key: "[REDACTED]" if _SENSITIVE_FIELD.search(str(key)) else _sanitize_value(item)
            for key, item in value.items()
        }
    if isinstance(value, list):
        return [_sanitize_value(item) for item in value]
    return value


def parse_cloudtrail_json(content: bytes):
    try:
        text = content.decode("utf-8-sig")
        payload = json.loads(text)
    except UnicodeDecodeError as exc:
        raise ValueError("CloudTrail file must be UTF-8 encoded JSON") from exc
    except json.JSONDecodeError as exc:
        raise ValueError(f"Invalid JSON: {exc.msg}") from exc

    if isinstance(payload, list):
        records = payload
    elif isinstance(payload, dict) and isinstance(payload.get("Records"), list):
        records = payload["Records"]
    elif isinstance(payload, dict):
        records = [payload]
    else:
        raise ValueError("CloudTrail JSON must be an object, a Records array, or an event array")
    if len(records) > 5000:
        raise ValueError("CloudTrail import limit is 5,000 events")
    return records


def parse_event_time(value):
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        parsed = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    except ValueError as exc:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def extract_target_resource(record, account_id=None):
    params = record.get("requestParameters") or record.get("request_parameters") or {}
    resources = record.get("resources") or record.get("Resources") or []
    if isinstance(resources, list):
        for resource in resources:
            if isinstance(resource, dict) and resource.get("ARN"):
                return str(resource["ARN"])
            if isinstance(resource, str):
                return resource
    for key in ("roleArn", "roleName", "policyArn", "policyName", "arn"):
        if isinstance(params, dict) and params.get(key):
            value = str(params[key])
            if key == "roleName" and account_id and "/" not in value:
                return f"arn:aws:iam::{account_id}:role/{value}"
            return value
    return None


def extract_cloudtrail_event(record, import_index):
    if not isinstance(record, dict):
        raise ValueError("Each CloudTrail record must be an object")
    event_name = record.get("eventName") or record.get("EventName")
    if not isinstance(event_name, str) or not event_name:
        raise ValueError("eventName is required")
    if len(event_name) > 200:
        raise ValueError("eventName exceeds 200 characters")
    event_time_value = record.get("eventTime") or record.get("EventTime")
    event_time = parse_event_time(event_time_value)
    missing_fields = []
    warnings = []
    if event_time is None:
        missing_fields.append("event_time")
        warnings.append(
            "EventTime is missing or invalid; time-based correlation is unavailable."
        )

    identity = record.get("userIdentity") or record.get("UserIdentity") or {}
    if not isinstance(identity, dict):
        identity = {}
    actor_arn = (
        identity.get("arn")
        or identity.get("Arn")
        or (identity.get("sessionContext", {}).get("sessionIssuer", {}).get("arn")
            if isinstance(identity.get("sessionContext"), dict)
            else None)
    )
    if actor_arn is not None and len(str(actor_arn)) > 500:
        raise ValueError("actor ARN exceeds 500 characters")
    actor_type = identity.get("type") or identity.get("Type")
    if actor_arn is None:
        missing_fields.append("actor_arn")
        warnings.append("Actor identity is unavailable.")
    account_id = (
        identity.get("accountId") or identity.get("AccountId")
        or (identity.get("sessionContext", {}).get("sessionIssuer", {}).get("accountId")
            if isinstance(identity.get("sessionContext"), dict)
            else None)
        or record.get("recipientAccountId") or record.get("RecipientAccountId")
    )
    request_params = record.get("requestParameters") or record.get("RequestParameters") or {}
    if not isinstance(request_params, dict):
        request_params = {}
        warnings.append("Request parameters are malformed and were not interpreted.")
    policy_info = {}
    for key in ("policyDocument", "policyVersion", "policyName", "roleName", "roleArn"):
        if key in request_params:
            policy_info[key] = request_params[key]
    target = extract_target_resource(record, str(account_id) if account_id is not None else None)
    if target is not None and len(target) > 500:
        raise ValueError("target resource exceeds 500 characters")
    if target is None:
        missing_fields.append("target_resource")
        warnings.append("Affected resource information is unavailable.")
    event_id = record.get("eventID") or record.get("EventId") or record.get("eventId")
    if event_id is not None and len(str(event_id)) > 100:
        raise ValueError("eventID exceeds 100 characters")
    if event_id:
        stable_id = str(event_id)
    else:
        fingerprint = json.dumps({
            "event_name": event_name,
            "event_time": event_time.isoformat() if event_time else None,
            "actor_arn": actor_arn,
            "account_id": str(account_id) if account_id is not None else None,
            "target_resource": target,
            "request_parameters": request_params,
        }, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)
        stable_id = f"cloudtrail-{hashlib.sha256(fingerprint.encode('utf-8')).hexdigest()[:32]}"
    return {
        "id": stable_id,
        "event_id": str(event_id) if event_id else None,
        "event_name": event_name,
        "event_time": event_time,
        "actor_arn": actor_arn,
        "actor_type": actor_type,
        "aws_account_id": str(account_id) if account_id is not None else None,
        "target_resource": target,
        "source_ip": record.get("sourceIPAddress") or record.get("SourceIpAddress"),
        "request_parameters": _sanitize_value(request_params),
        "policy_information": policy_info,
        "raw_event": _sanitize_value(record),
        "validation_status": "complete" if not missing_fields else "incomplete",
        "missing_fields": sorted(set(missing_fields)),
        "warnings": sorted(set(warnings)),
    }
