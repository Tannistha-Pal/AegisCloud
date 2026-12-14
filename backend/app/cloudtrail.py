"""Initial CloudTrail JSON upload parsing and correlation helpers."""

import json
from datetime import datetime, timedelta, timezone


PRIORITY_EVENTS = {
    "AttachRolePolicy", "DetachRolePolicy", "PutRolePolicy", "DeleteRolePolicy",
    "UpdateAssumeRolePolicy", "CreatePolicyVersion", "SetDefaultPolicyVersion",
    "DeletePolicyVersion",
}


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
        raise ValueError("EventTime is required")
    try:
        parsed = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValueError("EventTime must be an ISO 8601 timestamp") from exc
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def extract_target_resource(record):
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
            return str(params[key])
    return None


def extract_cloudtrail_event(record, import_index):
    if not isinstance(record, dict):
        raise ValueError("Each CloudTrail record must be an object")
    event_name = record.get("eventName") or record.get("EventName")
    if not isinstance(event_name, str) or not event_name:
        raise ValueError("eventName is required")
    event_time_value = record.get("eventTime") or record.get("EventTime")
    event_time = parse_event_time(event_time_value)

    identity = record.get("userIdentity") or record.get("UserIdentity") or {}
    if not isinstance(identity, dict):
        identity = {}
    actor_arn = identity.get("arn") or identity.get("Arn")
    actor_type = identity.get("type") or identity.get("Type")
    account_id = (
        identity.get("accountId") or identity.get("AccountId")
        or record.get("recipientAccountId") or record.get("RecipientAccountId")
    )
    request_params = record.get("requestParameters") or record.get("RequestParameters") or {}
    if not isinstance(request_params, dict):
        request_params = {}
    policy_info = {}
    for key in ("policyDocument", "policyVersion", "policyName", "roleName", "roleArn"):
        if key in request_params:
            policy_info[key] = request_params[key]
    target = extract_target_resource(record)
    event_id = record.get("eventID") or record.get("EventId") or record.get("eventId")
    stable_id = str(event_id) if event_id else f"cloudtrail-{import_index}-{abs(hash((event_name, event_time.isoformat(), actor_arn, target)))}"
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
        "request_parameters": request_params,
        "policy_information": policy_info,
        "raw_event": record,
    }
