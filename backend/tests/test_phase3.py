import copy
import json
import urllib.parse
from datetime import datetime, timezone

import boto3
import pytest
from botocore.exceptions import ClientError, EndpointConnectionError
from botocore.stub import Stubber
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.aws_collector import AWSCollectionError, AWSIAMCollector, validate_connection
from app.aws_integration import persist_role_collection
from app.cloudtrail import extract_cloudtrail_event, parse_cloudtrail_json
from app.db import (
    AWSCollectionRun, AWSManagedPolicyVersion, Identity, PolicySnapshot,
    TrustPolicySnapshot, utcnow,
)
from app.trust_policy import compare_trust_policies, normalize_trust_policy


def role_summary(name, account="111122223333"):
    return {
        "Path": "/",
        "RoleName": name,
        "RoleId": f"AROA{name}".ljust(16, "X"),
        "Arn": f"arn:aws:iam::{account}:role/{name}",
        "CreateDate": datetime(2026, 1, 1, tzinfo=timezone.utc),
        "AssumeRolePolicyDocument": json.dumps({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Principal": {"Service": "ec2.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }],
        }),
    }


def test_mocked_iam_role_collection_and_pagination():
    iam = boto3.client(
        "iam",
        region_name="us-east-1",
        aws_access_key_id="testing",
        aws_secret_access_key="testing",
    )
    stubber = Stubber(iam)
    first = role_summary("Payment-Service")
    second = role_summary("Audit-Service")

    stubber.add_response("list_roles", {
        "Roles": [first],
        "IsTruncated": True,
        "Marker": "next-page",
    })
    stubber.add_response("list_roles", {
        "Roles": [second],
        "IsTruncated": False,
    }, {"Marker": "next-page"})

    for role in (first, second):
        stubber.add_response("list_attached_role_policies", {
            "AttachedPolicies": [{
                "PolicyName": "ReadOnly",
                "PolicyArn": f"arn:aws:iam::aws:policy/ReadOnly",
            }],
            "IsTruncated": False,
        }, {"RoleName": role["RoleName"]})
        stubber.add_response("get_policy", {
            "Policy": {
                "PolicyName": "ReadOnly",
                "Arn": "arn:aws:iam::aws:policy/ReadOnly",
                "DefaultVersionId": "v1",
            },
        }, {"PolicyArn": "arn:aws:iam::aws:policy/ReadOnly"})
        stubber.add_response("list_policy_versions", {
            "Versions": [
                {
                    "VersionId": "v1",
                    "IsDefaultVersion": True,
                    "CreateDate": datetime(2026, 1, 1, tzinfo=timezone.utc),
                },
                {
                    "VersionId": "v2",
                    "IsDefaultVersion": False,
                    "CreateDate": datetime(2026, 1, 2, tzinfo=timezone.utc),
                },
            ],
            "IsTruncated": False,
        }, {"PolicyArn": "arn:aws:iam::aws:policy/ReadOnly"})
        stubber.add_response("get_policy_version", {
            "PolicyVersion": {
                "Document": json.dumps({
                    "Version": "2012-10-17",
                    "Statement": [{
                        "Effect": "Allow",
                        "Action": "s3:GetObject",
                        "Resource": "*",
                    }],
                }),
                "VersionId": "v1",
                "IsDefaultVersion": True,
            },
        }, {"PolicyArn": "arn:aws:iam::aws:policy/ReadOnly", "VersionId": "v1"})
        stubber.add_response("get_policy_version", {
            "PolicyVersion": {
                "Document": urllib.parse.quote(json.dumps({
                    "Version": "2012-10-17",
                    "Statement": [{
                        "Effect": "Allow",
                        "Action": "s3:GetObject",
                        "Resource": "arn:aws:s3:::historical/*",
                    }],
                })),
                "VersionId": "v2",
                "IsDefaultVersion": False,
            },
        }, {"PolicyArn": "arn:aws:iam::aws:policy/ReadOnly", "VersionId": "v2"})
        stubber.add_response("list_role_policies", {
            "PolicyNames": ["InlineAudit"],
            "IsTruncated": False,
        }, {"RoleName": role["RoleName"]})
        stubber.add_response("get_role_policy", {
            "RoleName": role["RoleName"],
            "PolicyName": "InlineAudit",
            "PolicyDocument": json.dumps({
                "Version": "2012-10-17",
                "Statement": [{
                    "Effect": "Allow",
                    "Action": "logs:PutLogEvents",
                    "Resource": "*",
                }],
            }),
        }, {"RoleName": role["RoleName"], "PolicyName": "InlineAudit"})

    with stubber:
        result = AWSIAMCollector(region="us-east-1", client=iam, account_id="111122223333").collect()

    assert result["identities_discovered"] == 2
    assert result["policies_collected"] == 4
    assert result["failure_count"] == 0
    assert result["policy_versions_collected"] == 4
    assert all(
        {version["version_id"] for version in role["attached_managed_policies"][0]["versions"]}
        == {"v1", "v2"}
        for role in result["roles"]
    )
    assert {role["name"] for role in result["roles"]} == {"Payment-Service", "Audit-Service"}
    assert all(role["attached_managed_policies"] for role in result["roles"])
    assert all(role["inline_policies"] for role in result["roles"])
    assert all(role["trust_policy"]["Statement"] for role in result["roles"])


def test_role_enumeration_uses_pagination_and_preserves_metadata():
    iam = boto3.client(
        "iam",
        region_name="us-east-1",
        aws_access_key_id="testing",
        aws_secret_access_key="testing",
    )
    stubber = Stubber(iam)
    first = role_summary("Payment-Service")
    second = role_summary("Audit-Service")
    stubber.add_response("list_roles", {
        "Roles": [first],
        "IsTruncated": True,
        "Marker": "next-page",
    })
    stubber.add_response("list_roles", {
        "Roles": [second],
        "IsTruncated": False,
    }, {"Marker": "next-page"})

    with stubber:
        result = AWSIAMCollector(
            region="us-east-1",
            client=iam,
            account_id="111122223333",
        ).list_roles()

    assert [role["name"] for role in result["roles"]] == ["Payment-Service", "Audit-Service"]
    assert result["roles"][0]["arn"].endswith(":role/Payment-Service")
    assert result["account_id"] == "111122223333"


def test_selected_role_collection_with_inline_and_trust_policy():
    iam = boto3.client(
        "iam",
        region_name="us-west-2",
        aws_access_key_id="testing",
        aws_secret_access_key="testing",
    )
    role = role_summary("Worker")
    stubber = Stubber(iam)
    stubber.add_response("get_role", {"Role": role}, {"RoleName": "Worker"})
    stubber.add_response("list_attached_role_policies", {
        "AttachedPolicies": [],
        "IsTruncated": False,
    }, {"RoleName": "Worker"})
    stubber.add_response("list_role_policies", {
        "PolicyNames": ["InlineWorker"],
        "IsTruncated": False,
    }, {"RoleName": "Worker"})
    stubber.add_response("get_role_policy", {
        "RoleName": "Worker",
        "PolicyName": "InlineWorker",
        "PolicyDocument": json.dumps({
            "Version": "2012-10-17",
            "Statement": {
                "Effect": "Allow",
                "Action": "dynamodb:GetItem",
                "Resource": "arn:aws:dynamodb:us-west-2:111122223333:table/orders",
            },
        }),
    }, {"RoleName": "Worker", "PolicyName": "InlineWorker"})

    with stubber:
        result = AWSIAMCollector(region="us-west-2", client=iam, account_id="111122223333").collect("Worker")

    assert result["identities_discovered"] == 1
    assert result["policies_collected"] == 1
    assert result["roles"][0]["trust_policy"]["Statement"][0]["Principal"]["Service"] == "ec2.amazonaws.com"


def test_collection_retries_throttling_and_bounded_network_failures():
    iam = boto3.client(
        "iam",
        region_name="us-east-1",
        aws_access_key_id="testing",
        aws_secret_access_key="testing",
    )
    collector = AWSIAMCollector(client=iam, account_id="111122223333", retry_delay=0)
    attempts = {"count": 0}

    def throttled_then_success():
        attempts["count"] += 1
        if attempts["count"] == 1:
            raise ClientError(
                {"Error": {"Code": "Throttling", "Message": "slow down"}},
                "ListRoles",
            )
        return {"Roles": [], "IsTruncated": False}

    assert collector._call(throttled_then_success) == {"Roles": [], "IsTruncated": False}
    assert attempts["count"] == 2

    attempts["count"] = 0

    def timeout():
        attempts["count"] += 1
        raise EndpointConnectionError(endpoint_url="https://iam.example.invalid")

    with pytest.raises(AWSCollectionError, match="EndpointConnectionError"):
        collector._call(timeout)
    assert attempts["count"] == 3


def test_selected_missing_role_and_malformed_pagination_are_errors():
    iam = boto3.client(
        "iam",
        region_name="us-east-1",
        aws_access_key_id="testing",
        aws_secret_access_key="testing",
    )
    stubber = Stubber(iam)
    stubber.add_client_error(
        "get_role",
        service_error_code="NoSuchEntity",
        service_message="Role not found",
        expected_params={"RoleName": "Deleted-Role"},
    )
    with stubber, pytest.raises(AWSCollectionError, match="NoSuchEntity"):
        AWSIAMCollector(client=iam, account_id="111122223333").collect("Deleted-Role")

    class MalformedClient:
        @staticmethod
        def list_roles():
            return {"Roles": {}, "IsTruncated": False}

    with pytest.raises(AWSCollectionError, match="malformed Roles"):
        AWSIAMCollector(
            client=MalformedClient(),
            account_id="111122223333",
        ).collect()


def test_resource_failure_preserves_role_and_inline_policy():
    iam = boto3.client(
        "iam",
        region_name="us-east-1",
        aws_access_key_id="testing",
        aws_secret_access_key="testing",
    )
    role = role_summary("Partial-Service")
    stubber = Stubber(iam)
    stubber.add_response("list_roles", {"Roles": [role], "IsTruncated": False})
    stubber.add_response("list_attached_role_policies", {
        "AttachedPolicies": [{
            "PolicyName": "DeniedPolicy",
            "PolicyArn": "arn:aws:iam::aws:policy/DeniedPolicy",
        }],
        "IsTruncated": False,
    }, {"RoleName": "Partial-Service"})
    stubber.add_client_error(
        "get_policy",
        service_error_code="AccessDenied",
        service_message="not authorized",
        expected_params={"PolicyArn": "arn:aws:iam::aws:policy/DeniedPolicy"},
    )
    stubber.add_response("list_role_policies", {
        "PolicyNames": ["InlinePartial"],
        "IsTruncated": False,
    }, {"RoleName": "Partial-Service"})
    stubber.add_response("get_role_policy", {
        "RoleName": "Partial-Service",
        "PolicyName": "InlinePartial",
        "PolicyDocument": json.dumps({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Action": "logs:PutLogEvents",
                "Resource": "*",
            }],
        }),
    }, {"RoleName": "Partial-Service", "PolicyName": "InlinePartial"})

    with stubber:
        result = AWSIAMCollector(
            client=iam,
            account_id="111122223333",
            retry_delay=0,
        ).collect()

    assert result["identities_discovered"] == 1
    assert result["roles"][0]["inline_policies"][0]["name"] == "InlinePartial"
    assert result["roles"][0]["attached_managed_policies"] == []
    assert result["failure_count"] == 1
    assert result["errors"][0]["stage"] == "managed_policy"
    assert "AccessDenied" in result["errors"][0]["error"]


def test_collection_api_distinguishes_complete_partial_and_failed(client, monkeypatch):
    behavior = {"mode": "complete"}
    role = {
        "name": "Partial-Service",
        "arn": "arn:aws:iam::111122223333:role/Partial-Service",
        "region": "us-east-1",
        "role_id": "AROA0123456789ABCDEF",
        "path": "/",
        "create_date": None,
        "description": None,
        "max_session_duration": 3600,
        "permissions_boundary": None,
        "tags": [],
        "attached_managed_policies": [],
        "inline_policies": [],
        "trust_policy": {
            "Statement": {
                "Effect": "Allow",
                "Principal": {"Service": "ec2.amazonaws.com"},
                "Action": "sts:AssumeRole",
            },
        },
        "_collection_errors": [{
            "role_name": "Partial-Service",
            "stage": "inline_policies",
            "error": "AccessDenied",
        }],
    }

    class FakeCollector:
        def __init__(self, **kwargs):
            pass

        def collect(self, role_name):
            if behavior["mode"] == "failed":
                raise AWSCollectionError("NoSuchEntity: role unavailable")
            if behavior["mode"] == "partial":
                return {
                    "account_id": "111122223333",
                    "region": "us-east-1",
                    "roles": [copy.deepcopy(role)],
                    "identities_discovered": 1,
                    "policies_collected": 0,
                    "policy_versions_collected": 0,
                    "failure_count": 1,
                    "errors": role["_collection_errors"],
                }
            return {
                "account_id": "111122223333",
                "region": "us-east-1",
                "roles": [],
                "identities_discovered": 0,
                "policies_collected": 0,
                "policy_versions_collected": 0,
                "failure_count": 0,
                "errors": [],
            }

    monkeypatch.setattr("app.main.AWSIAMCollector", FakeCollector)
    complete = client.post("/api/aws/collect", json={})
    assert complete.status_code == 200
    assert complete.json()["status"] == "complete"

    behavior["mode"] = "partial"
    partial = client.post("/api/aws/collect", json={"role_name": "Partial-Service"})
    assert partial.status_code == 200
    assert partial.json()["status"] == "partial"
    assert partial.json()["failure_count"] == 1

    behavior["mode"] = "failed"
    failed = client.post("/api/aws/collect", json={"role_name": "Missing"})
    assert failed.status_code == 200
    assert failed.json()["status"] == "failed"
    assert failed.json()["failure_count"] == 1


def test_missing_credentials_validation(monkeypatch):
    def missing_session(**kwargs):
        class NoCredentialsError(Exception):
            pass
        raise NoCredentialsError("credentials unavailable")

    monkeypatch.setattr("app.aws_collector.create_session", missing_session)
    result = validate_connection(region="us-east-1")
    assert result["status"] == "missing_credentials"
    assert "credentials" in result["error"].lower()


def test_new_removed_wildcard_external_account_and_condition_trust_drift():
    previous = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"AWS": "111122223333"},
            "Action": "sts:AssumeRole",
            "Condition": {"StringEquals": {"sts:ExternalId": "approved"}},
        }, {
            "Effect": "Allow",
            "Principal": {"Service": "ec2.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    }
    current = copy.deepcopy(previous)
    current["Statement"][0]["Principal"]["AWS"] = "444455556666"
    current["Statement"][0]["Condition"] = {"StringEquals": {"sts:ExternalId": "changed"}}
    current["Statement"].append({
        "Effect": "Allow",
        "Principal": "*",
        "Action": "sts:AssumeRole",
    })

    comparison = compare_trust_policies(previous, current)

    assert any(principal["value"] == "*" for principal in comparison["added_principals"])
    assert any(principal["value"] == "AWS:444455556666" for principal in comparison["added_principals"])
    assert any(principal["value"] == "AWS:111122223333" for principal in comparison["removed_principals"])
    assert "TRUST-WILDCARD-PRINCIPAL" in comparison["triggered_rules"]
    assert "TRUST-AWS-ACCOUNT-CHANGED" in comparison["triggered_rules"]
    assert "TRUST-CONDITION-CHANGED" in comparison["triggered_rules"]
    assert comparison["risk_level"] == "critical"


def test_trust_service_principal_and_multiple_statements():
    previous = {
        "Statement": [
            {"Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"}, "Action": "sts:AssumeRole"},
            {"Effect": "Allow", "Principal": {"AWS": "111122223333"}, "Action": "sts:AssumeRole"},
        ],
    }
    current = {
        "Statement": [
            {"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"}, "Action": "sts:AssumeRole"},
            {"Effect": "Allow", "Principal": {"AWS": "111122223333"}, "Action": "sts:AssumeRole"},
        ],
    }
    comparison = compare_trust_policies(previous, current)
    assert "TRUST-SERVICE-PRINCIPAL-CHANGED" in comparison["triggered_rules"]
    assert len(comparison["added_principals"]) == 1
    assert len(comparison["removed_principals"]) == 1


def test_unsupported_trust_constructs_are_preserved_and_only_changes_are_reported():
    previous = {
        "FuturePolicyMetadata": {"mode": "strict"},
        "Statement": {
            "Effect": "Allow",
            "Principal": {"Service": "lambda.amazonaws.com"},
            "Action": "sts:AssumeRole",
            "FutureCondition": {"audience": "payments"},
        },
    }

    normalized = normalize_trust_policy(previous)
    statement_construct = next(
        construct for construct in normalized["unsupported_constructs"]
        if construct["context"] == "statement"
    )
    assert statement_construct["statement"]["FutureCondition"] == {
        "audience": "payments",
    }
    assert any("FuturePolicyMetadata" in warning for warning in normalized["warnings"])

    unchanged = compare_trust_policies(previous, copy.deepcopy(previous))
    assert unchanged["drift_category"] == "none"
    assert unchanged["triggered_rules"] == []
    assert unchanged["warnings"]
    assert unchanged["unsupported_constructs_changed"] is False

    current = copy.deepcopy(previous)
    current["Statement"]["FutureCondition"]["audience"] = "other"
    changed = compare_trust_policies(previous, current)
    assert changed["drift_category"] == "trust-policy-drift"
    assert "TRUST-UNSUPPORTED-CONSTRUCT" in changed["triggered_rules"]
    assert changed["risk_score"] == 0
    assert changed["current_value"] == current
    assert "semantics were not evaluated" in changed["explanation"]


def test_cloudtrail_json_parsing_and_iam_event_extraction():
    payload = {
        "Records": [{
            "eventID": "event-1",
            "eventName": "UpdateAssumeRolePolicy",
            "eventTime": "2026-01-01T12:00:00Z",
            "userIdentity": {"type": "AssumedRole", "arn": "arn:aws:sts::111122223333:assumed-role/Admin/admin"},
            "recipientAccountId": "111122223333",
            "sourceIPAddress": "203.0.113.10",
            "requestParameters": {
                "roleName": "Payment-Service",
                "policyDocument": "{\"Statement\":[]}",
            },
            "resources": [{"ARN": "arn:aws:iam::111122223333:role/Payment-Service"}],
        }],
    }
    records = parse_cloudtrail_json(__import__("json").dumps(payload).encode())
    event = extract_cloudtrail_event(records[0], 1)
    assert event["event_name"] == "UpdateAssumeRolePolicy"
    assert event["aws_account_id"] == "111122223333"
    assert event["actor_arn"].endswith("/Admin/admin")
    assert event["target_resource"].endswith(":role/Payment-Service")
    assert event["source_ip"] == "203.0.113.10"
    assert "policyDocument" in event["policy_information"]


def test_cloudtrail_invalid_json():
    with pytest.raises(ValueError, match="Invalid JSON"):
        parse_cloudtrail_json(b"{not-json")


def test_cloudtrail_incomplete_and_deterministic_duplicate_events():
    incomplete = {
        "eventName": "UpdateAssumeRolePolicy",
        "eventTime": "not-a-timestamp",
        "requestParameters": {"roleName": "Payment-Service"},
    }
    extracted = extract_cloudtrail_event(incomplete, 1)
    assert extracted["event_time"] is None
    assert extracted["validation_status"] == "incomplete"
    assert "event_time" in extracted["missing_fields"]
    assert "actor_arn" in extracted["missing_fields"]

    payload = json.dumps({"Records": [incomplete, incomplete]}).encode()
    first = extract_cloudtrail_event(incomplete, 1)
    second = extract_cloudtrail_event(incomplete, 2)
    assert first["id"] == second["id"]
    assert first["event_id"] is None

    # A deterministic fallback ID is used even when CloudTrail omits eventID.
    assert first["id"].startswith("cloudtrail-")


def test_cloudtrail_sensitive_request_fields_are_redacted():
    event = extract_cloudtrail_event({
        "eventName": "UpdateAssumeRolePolicy",
        "eventTime": "2026-01-01T12:00:00Z",
        "requestParameters": {
            "roleName": "Payment-Service",
            "clientSecret": "do-not-store",
            "nested": {"sessionToken": "do-not-store-either"},
        },
    }, 1)
    assert event["request_parameters"]["clientSecret"] == "[REDACTED]"
    assert event["request_parameters"]["nested"]["sessionToken"] == "[REDACTED]"
    assert event["raw_event"]["requestParameters"]["clientSecret"] == "[REDACTED]"


def test_trust_api_snapshot_baseline_comparison_and_review(client):
    registered = client.post("/api/identities", json={
        "name": "Payment-Service",
        "identity_type": "role",
        "environment": "aws",
        "owner": "Security",
    })
    identity_id = registered.json()["id"]
    baseline_policy = {
        "FuturePolicyMetadata": {"mode": "preserve"},
        "Statement": {
            "Effect": "Allow",
            "Principal": {"Service": "ec2.amazonaws.com"},
            "Action": "sts:AssumeRole",
            "FutureCondition": {"audience": "payments"},
        },
    }
    baseline = client.post(f"/api/trust/identities/{identity_id}/snapshots", json={
        "trust_policy": baseline_policy,
        "source": "synthetic",
    })
    assert baseline.status_code == 200
    assert baseline.json()["baseline_required"] is True
    assert baseline.json()["snapshot"]["trust_policy"] == baseline_policy
    assert any("FuturePolicyMetadata" in warning for warning in baseline.json()["snapshot"]["warnings"])
    comparison_before_baseline = client.get(
        f"/api/trust/identities/{identity_id}/comparison",
    ).json()
    assert comparison_before_baseline["current"]["trust_policy"] == baseline_policy
    assert comparison_before_baseline["current"]["source"] == "synthetic"
    assert comparison_before_baseline["current"]["warnings"]
    captured = client.post(f"/api/trust/identities/{identity_id}/baseline", json={"note": "Initial trust"})
    assert captured.status_code == 200

    changed = client.post(f"/api/trust/identities/{identity_id}/snapshots", json={
        "trust_policy": {
            "Statement": {
                "Effect": "Allow",
                "Principal": "*",
                "Action": "sts:AssumeRole",
            },
        },
        "source": "operator-supplied",
    })
    assert changed.status_code == 200
    finding_id = changed.json()["finding"]["id"]
    assert changed.json()["finding"]["source"] == "operator-supplied"
    assert changed.json()["comparison"]["unsupported_constructs_changed"] is True
    assert changed.json()["comparison"]["risk_level"] == "high"

    reviewed = client.patch(f"/api/trust/findings/{finding_id}", json={"status": "reviewed"})
    assert reviewed.status_code == 200
    assert reviewed.json()["status"] == "reviewed"
    listed = client.get("/api/trust/findings", params={"risk_level": "high", "status": "reviewed"})
    assert listed.json()["total"] == 1


def test_cloudtrail_upload_api_and_invalid_upload(client):
    good = client.post(
        "/api/cloudtrail/upload",
        files={"file": ("cloudtrail.json", __import__("json").dumps({
            "Records": [{
                "eventID": "test-event",
                "eventName": "UpdateAssumeRolePolicy",
                "eventTime": "2026-01-01T12:00:00Z",
                "recipientAccountId": "111122223333",
                "requestParameters": {"roleName": "Payment-Service"},
            }],
        }).encode(), "application/json")},
    )
    assert good.status_code == 200
    assert good.json()["accepted"] == 1
    assert good.json()["source"] == "CLOUDTRAIL-UPLOAD"
    assert client.get("/api/cloudtrail/events").json()["total"] == 1

    invalid = client.post(
        "/api/cloudtrail/upload",
        files={"file": ("invalid.json", b"{bad", "application/json")},
    )
    assert invalid.status_code == 422


def test_mocked_role_collection_persists_permission_and_trust_snapshots(client):
    role = {
        "name": "Stubbed-Payment-Service",
        "arn": "arn:aws:iam::111122223333:role/Stubbed-Payment-Service",
        "role_id": "AROA0123456789ABCDEF",
        "path": "/",
        "description": None,
        "create_date": None,
        "max_session_duration": 3600,
        "permissions_boundary": None,
        "tags": [],
        "attached_managed_policies": [{
            "name": "ReadOnly",
            "arn": "arn:aws:iam::aws:policy/ReadOnly",
            "default_version_id": "v2",
            "document": {
                "Version": "2012-10-17",
                "Statement": [{
                    "Effect": "Allow",
                    "Action": "s3:GetObject",
                    "Resource": "*",
                }],
            },
            "versions": [
                {
                    "version_id": "v1",
                    "is_default": False,
                    "create_date": "2026-01-01T00:00:00+00:00",
                    "document": {
                        "Version": "2012-10-17",
                        "Statement": [{
                            "Effect": "Allow",
                            "Action": "s3:GetObject",
                            "Resource": "arn:aws:s3:::historical/*",
                        }],
                    },
                },
                {
                    "version_id": "v2",
                    "is_default": True,
                    "create_date": "2026-01-02T00:00:00+00:00",
                    "document": {
                        "Version": "2012-10-17",
                        "Statement": [{
                            "Effect": "Allow",
                            "Action": "s3:GetObject",
                            "Resource": "*",
                        }],
                    },
                },
            ],
        }],
        "inline_policies": [{
            "name": "InlinePayment",
            "document": {
                "Version": "2012-10-17",
                "Statement": [{
                    "Effect": "Allow",
                    "Action": "s3:GetObject",
                    "Resource": "arn:aws:s3:::payments/*",
                }],
            },
        }],
        "trust_policy": {
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Principal": {"Service": "ec2.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }],
        },
    }

    with Session(client.app.state.engine) as session:
        run = AWSCollectionRun(
            id="mocked-run",
            region="us-east-1",
            source="mocked",
            status="running",
            started_at=utcnow(),
            identities_discovered=1,
            policies_collected=1,
            failure_count=0,
            errors=[],
            data={},
        )
        session.add(run)
        session.flush()
        persisted = persist_role_collection(session, run.id, role, source="mocked")
        session.commit()

        identity = session.get(Identity, persisted["identity_id"])
        policy_snapshot = session.get(PolicySnapshot, persisted["policy_snapshot_id"])
        trust_snapshot = session.get(TrustPolicySnapshot, persisted["trust_snapshot_id"])
        assert identity.provider == "aws"
        assert identity.data["source"] == "mocked"
        assert {tuple(grant.values()) for grant in policy_snapshot.grants} == {
            ("s3:getobject", "*"),
            ("s3:getobject", "arn:aws:s3:::payments/*"),
        }
        assert trust_snapshot.source == "mocked"
        assert trust_snapshot.normalized_principals == ["Service:ec2.amazonaws.com"]
        versions = session.scalars(
            select(AWSManagedPolicyVersion).where(
                AWSManagedPolicyVersion.collection_run_id == "mocked-run"
            )
        ).all()
        assert {version.version_id for version in versions} == {"v1", "v2"}
        assert {version.version_id for version in versions if version.is_default} == {"v2"}
        assert all(version.document for version in versions)

    response = client.get("/api/aws/collections/mocked-run/policy-versions")
    assert response.status_code == 200
    assert response.json()["total"] == 2
    assert {item["version_id"] for item in response.json()["items"]} == {"v1", "v2"}


def test_cloudtrail_upload_correlates_possible_trust_finding(client):
    registered = client.post("/api/identities", json={
        "name": "Payment-Service",
        "identity_type": "role",
        "environment": "aws",
        "owner": "Security",
    })
    identity_id = registered.json()["id"]
    with Session(client.app.state.engine) as session:
        identity = session.get(Identity, identity_id)
        identity.account_id = "111122223333"
        identity.arn = "arn:aws:iam::111122223333:role/Payment-Service"
        session.commit()
    baseline = client.post(f"/api/trust/identities/{identity_id}/snapshots", json={
        "trust_policy": {
            "Statement": {
                "Effect": "Allow",
                "Principal": {"Service": "ec2.amazonaws.com"},
                "Action": "sts:AssumeRole",
            },
        },
        "source": "synthetic",
    })
    assert baseline.status_code == 200
    assert client.post(f"/api/trust/identities/{identity_id}/baseline", json={}).status_code == 200
    changed = client.post(f"/api/trust/identities/{identity_id}/snapshots", json={
        "trust_policy": {
            "Statement": {
                "Effect": "Allow",
                "Principal": "*",
                "Action": "sts:AssumeRole",
            },
        },
        "source": "synthetic",
    })
    finding_id = changed.json()["finding"]["id"]

    uploaded = client.post(
        "/api/cloudtrail/upload",
        files={"file": ("cloudtrail.json", json.dumps({
            "Records": [{
                "eventID": "correlation-event",
                "eventName": "UpdateAssumeRolePolicy",
                "eventTime": changed.json()["finding"]["created_at"],
                "recipientAccountId": "111122223333",
                "requestParameters": {"roleName": "Payment-Service"},
                "resources": [{"ARN": "arn:aws:iam::111122223333:role/Payment-Service"}],
            }],
        }).encode(), "application/json")},
    )
    assert uploaded.status_code == 200
    correlations = client.get(
        f"/api/cloudtrail/findings/{finding_id}/correlations",
        params={"finding_type": "trust"},
    )
    assert correlations.status_code == 200
    assert correlations.json()["correlations"]
    assert "not proof of causation" in correlations.json()["correlations"][0]["explanation"].lower()


def test_cloudtrail_correlation_requires_supported_exact_evidence(client):
    registered = client.post("/api/identities", json={
        "name": "Payment-Service",
        "identity_type": "role",
        "environment": "aws",
        "owner": "Security",
    })
    identity_id = registered.json()["id"]
    with Session(client.app.state.engine) as session:
        identity = session.get(Identity, identity_id)
        identity.account_id = "111122223333"
        identity.arn = "arn:aws:iam::111122223333:role/Payment-Service"
        session.commit()
    client.post(f"/api/trust/identities/{identity_id}/snapshots", json={
        "trust_policy": {
            "Statement": {
                "Effect": "Allow",
                "Principal": {"Service": "ec2.amazonaws.com"},
                "Action": "sts:AssumeRole",
            },
        },
        "source": "synthetic",
    })
    client.post(f"/api/trust/identities/{identity_id}/baseline", json={})
    changed = client.post(f"/api/trust/identities/{identity_id}/snapshots", json={
        "trust_policy": {
            "Statement": {
                "Effect": "Allow",
                "Principal": "*",
                "Action": "sts:AssumeRole",
            },
        },
        "source": "synthetic",
    })
    finding_id = changed.json()["finding"]["id"]

    unsupported = client.post(
        "/api/cloudtrail/upload",
        files={"file": ("unsupported.json", json.dumps({
            "Records": [{
                "eventID": "unsupported-event",
                "eventName": "GetCallerIdentity",
                "eventTime": changed.json()["finding"]["created_at"],
                "recipientAccountId": "111122223333",
                "resources": [{"ARN": "arn:aws:iam::111122223333:role/Payment-Service"}],
            }],
        }).encode(), "application/json")},
    )
    assert unsupported.status_code == 200
    assert client.get(
        f"/api/cloudtrail/findings/{finding_id}/correlations",
        params={"finding_type": "trust"},
    ).json()["correlations"] == []

    account_only = client.post(
        "/api/cloudtrail/upload",
        files={"file": ("account-only.json", json.dumps({
            "Records": [{
                "eventID": "account-only-event",
                "eventName": "UpdateAssumeRolePolicy",
                "eventTime": changed.json()["finding"]["created_at"],
                "recipientAccountId": "111122223333",
                "requestParameters": {"policyDocument": "{}"},
            }],
        }).encode(), "application/json")},
    )
    assert account_only.status_code == 200
    assert client.get(
        f"/api/cloudtrail/findings/{finding_id}/correlations",
        params={"finding_type": "trust"},
    ).json()["correlations"] == []

    incomplete = client.post(
        "/api/cloudtrail/upload",
        files={"file": ("incomplete.json", json.dumps({
            "Records": [{
                "eventName": "UpdateAssumeRolePolicy",
                "eventTime": "bad-time",
                "requestParameters": {"roleName": "Payment-Service"},
                "recipientAccountId": "111122223333",
            }],
        }).encode(), "application/json")},
    )
    assert incomplete.status_code == 200
    assert incomplete.json()["accepted"] == 1
    event = next(
        item for item in client.get("/api/cloudtrail/events").json()["items"]
        if "event_time" in item["missing_fields"]
    )
    assert event["validation_status"] == "incomplete"
    assert "event_time" in event["missing_fields"]
    correlations = client.get(
        f"/api/cloudtrail/findings/{finding_id}/correlations",
        params={"finding_type": "trust"},
    ).json()["correlations"]
    assert len(correlations) == 1
    assert correlations[0]["confidence"] == "medium"
    assert "timestamp" in correlations[0]["explanation"].lower()


def test_cloudtrail_duplicate_upload_is_deduplicated(client):
    record = {
        "eventName": "UpdateAssumeRolePolicy",
        "eventTime": "2026-01-01T12:00:00Z",
        "requestParameters": {"roleName": "Payment-Service"},
    }
    payload = json.dumps({"Records": [record, record]}).encode()
    response = client.post(
        "/api/cloudtrail/upload",
        files={"file": ("duplicate.json", payload, "application/json")},
    )
    assert response.status_code == 200
    assert response.json()["accepted"] == 1
    assert response.json()["duplicates"] == 1

    repeated = client.post(
        "/api/cloudtrail/upload",
        files={"file": ("duplicate-again.json", payload, "application/json")},
    )
    assert repeated.json()["accepted"] == 0
    assert repeated.json()["duplicates"] == 2
