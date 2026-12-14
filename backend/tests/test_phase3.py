import copy
import json
from datetime import datetime, timezone

import boto3
import pytest
from botocore.stub import Stubber
from sqlalchemy.orm import Session

from app.aws_collector import AWSIAMCollector, validate_connection
from app.aws_integration import persist_role_collection
from app.cloudtrail import extract_cloudtrail_event, parse_cloudtrail_json
from app.db import AWSCollectionRun, Identity, PolicySnapshot, TrustPolicySnapshot, utcnow
from app.trust_policy import compare_trust_policies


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
    assert {role["name"] for role in result["roles"]} == {"Payment-Service", "Audit-Service"}
    assert all(role["attached_managed_policies"] for role in result["roles"])
    assert all(role["inline_policies"] for role in result["roles"])
    assert all(role["trust_policy"]["Statement"] for role in result["roles"])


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


def test_trust_api_snapshot_baseline_comparison_and_review(client):
    registered = client.post("/api/identities", json={
        "name": "Payment-Service",
        "identity_type": "role",
        "environment": "aws",
        "owner": "Security",
    })
    identity_id = registered.json()["id"]
    baseline_policy = {
        "Statement": {
            "Effect": "Allow",
            "Principal": {"Service": "ec2.amazonaws.com"},
            "Action": "sts:AssumeRole",
        },
    }
    baseline = client.post(f"/api/trust/identities/{identity_id}/snapshots", json={
        "trust_policy": baseline_policy,
        "source": "synthetic",
    })
    assert baseline.status_code == 200
    assert baseline.json()["baseline_required"] is True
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
        "source": "mocked",
    })
    assert changed.status_code == 200
    finding_id = changed.json()["finding"]["id"]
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
        "attached_managed_policies": [],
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
        assert policy_snapshot.grants == [{
            "action": "s3:getobject",
            "resource": "arn:aws:s3:::payments/*",
        }]
        assert trust_snapshot.source == "mocked"
        assert trust_snapshot.normalized_principals == ["Service:ec2.amazonaws.com"]


def test_cloudtrail_upload_correlates_possible_trust_finding(client):
    registered = client.post("/api/identities", json={
        "name": "Payment-Service",
        "identity_type": "role",
        "environment": "aws",
        "owner": "Security",
    })
    identity_id = registered.json()["id"]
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
