import copy
import csv

import pytest

from app.iam import PolicyValidationError, compare_grants, parse_policy


def test_policy_parser_normalizes_action_resource_products_and_condition_warning():
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": ["S3:GetObject", "s3:PutObject"],
             "Resource": ["arn:aws:s3:::example/a", "arn:aws:s3:::example/b"],
             "Condition": {"StringEquals": {"aws:PrincipalTag/team": "blue"}}},
            {"Effect": "Deny", "Action": "s3:DeleteObject", "Resource": "*",
             "Condition": {"Bool": {"aws:SecureTransport": "false"}}},
        ],
    }

    grants, denials, warnings = parse_policy(policy)

    assert len(grants) == 4
    assert grants == sorted(grants, key=lambda grant: (grant["action"], grant["resource"]))
    assert {grant["action"] for grant in grants} == {"s3:getobject", "s3:putobject"}
    assert {grant["resource"] for grant in grants} == {
        "arn:aws:s3:::example/a", "arn:aws:s3:::example/b",
    }
    assert denials == [{
        "action": "s3:deleteobject", "resource": "*",
        "condition": {"Bool": {"aws:SecureTransport": "false"}},
    }]
    assert any("Condition clauses" in warning for warning in warnings)
    assert any("Explicit Deny" in warning for warning in warnings)


@pytest.mark.parametrize("policy", [
    [],
    {},
    {"Statement": []},
    {"Statement": {"Effect": "Allow", "Action": "*"}},
    {"Statement": {"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*", "NotAction": "s3:PutObject"}},
    {"Statement": {"Effect": "Allow", "NotAction": "s3:DeleteObject", "Resource": "*"}},
    {"Statement": {"Effect": "Allow", "Action": "s3:GetObject", "Resource": [""]}},
    {"Statement": {"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*", "Principal": "*"}},
    {"Statement": {"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*", "Unexpected": True}},
])
def test_policy_parser_rejects_unsupported_or_malformed_policy_shape(policy):
    with pytest.raises(PolicyValidationError):
        parse_policy(policy)


def test_grant_diff_explains_wildcard_and_privileged_risk():
    baseline = [{"action": "sqs:receivemessage", "resource": "arn:aws:sqs:us-east-1:111122223333:orders"}]
    current = baseline + [
        {"action": "iam:passrole", "resource": "*"},
        {"action": "sqs:deletemessage", "resource": "arn:aws:sqs:us-east-1:111122223333:orders"},
    ]

    diff = compare_grants(baseline, current)

    assert len(diff["added_permissions"]) == 2
    assert diff["removed_permissions"] == []
    assert diff["risk_level"] == "high"
    assert {reason["rule_id"] for reason in diff["reasons"]} == {
        "IAM-ALLOW-ADDED", "IAM-WILDCARD-RESOURCE", "IAM-PRIVILEGED-ACTION",
    }
    wildcard = compare_grants([], [{"action": "*", "resource": "*"}])
    assert wildcard["risk_score"] == 95
    assert wildcard["risk_level"] == "critical"


def test_seed_baseline_compare_status_dashboard_and_export(client):
    seeded = client.post("/api/identities/seed")
    assert seeded.status_code == 200
    assert seeded.json()["created_identities"] == 4
    assert seeded.json()["created_snapshots"] == 4
    assert seeded.json()["external_calls"] is False
    assert client.post("/api/identities/seed").json()["created_identities"] == 0

    inventory = client.get("/api/identities").json()
    assert inventory["total"] == 4
    identity = next(item for item in inventory["items"] if item["id"] == "syn_role_worker")
    assert identity["provider"] == "synthetic"
    assert identity["baseline"] is None
    assert len(identity["latest_snapshot"]["grants"]) == 2
    assert client.get("/api/dashboard").json()["baseline_coverage_percent"] == 0

    captured = client.post(
        f"/api/identities/{identity['id']}/baseline",
        json={"note": "Reviewed local fixture"},
    )
    assert captured.status_code == 200
    baseline_id = captured.json()["baseline"]["id"]
    assert captured.json()["baseline"]["grant_count"] == 2

    current = copy.deepcopy(identity["latest_snapshot"]["policy_document"])
    current["Statement"] = [
        {"Effect": "Allow", "Action": "sqs:ReceiveMessage",
         "Resource": "arn:aws:sqs:us-east-1:111122223333:orders"},
        {"Effect": "Allow", "Action": "iam:PassRole", "Resource": "*"},
    ]
    response = client.post(
        f"/api/identities/{identity['id']}/snapshots",
        json={"label": "Synthetic drift exercise", "policy_document": current},
    )
    assert response.status_code == 200
    body = response.json()
    assert body["baseline_required"] is False
    assert body["comparison"]["added_permissions"] == [
        {"action": "iam:passrole", "resource": "*"},
    ]
    assert body["comparison"]["removed_permissions"] == [
        {"action": "sqs:deletemessage", "resource": "arn:aws:sqs:us-east-1:111122223333:orders"},
    ]
    assert body["finding"]["risk_level"] == "high"
    assert body["finding"]["baseline_id"] == baseline_id
    assert client.get("/api/dashboard").json()["open_findings"] == 1

    finding_id = body["finding"]["id"]
    assert client.get(f"/api/findings/{finding_id}").json()["added_permissions"] == body["comparison"]["added_permissions"]
    approved = client.patch(f"/api/findings/{finding_id}", json={"status": "approved"})
    assert approved.status_code == 200
    assert approved.json()["status"] == "approved"
    assert client.get("/api/findings", params={"status": "approved"}).json()["total"] == 1
    assert client.get("/api/findings/export", params={"format": "json"}).status_code == 200
    csv_export = client.get("/api/findings/export", params={"format": "csv"})
    assert csv_export.status_code == 200
    assert "iam:passrole" in csv_export.text


@pytest.mark.parametrize("formula_prefix", ["=", "+", "-", "@"])
def test_findings_csv_escapes_spreadsheet_formula_prefixes(client, formula_prefix):
    registered = client.post("/api/identities", json={
        "name": f"{formula_prefix}1+1",
        "identity_type": "role",
    })
    assert registered.status_code == 201
    identity_id = registered.json()["id"]
    baseline_policy = {
        "Statement": [
            {"Effect": "Allow", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::example/*"},
        ],
    }
    changed_policy = {
        "Statement": [
            {"Effect": "Allow", "Action": ["s3:GetObject", "s3:PutObject"],
             "Resource": "arn:aws:s3:::example/*"},
        ],
    }
    assert client.post(
        f"/api/identities/{identity_id}/snapshots",
        json={"policy_document": baseline_policy},
    ).status_code == 200
    assert client.post(
        f"/api/identities/{identity_id}/baseline",
        json={"note": "CSV export test"},
    ).status_code == 200
    assert client.post(
        f"/api/identities/{identity_id}/snapshots",
        json={"policy_document": changed_policy},
    ).status_code == 200

    exported = client.get("/api/findings/export", params={"format": "csv"})
    assert exported.status_code == 200
    finding = next(
        row for row in csv.DictReader(exported.text.splitlines())
        if row["identity_id"] == identity_id
    )
    assert finding["identity_name"] == f"'{formula_prefix}1+1"


def test_invalid_snapshot_is_rejected_without_writing_and_no_baseline_is_truthful(client):
    client.post("/api/identities/seed")
    identity_id = "syn_role_api_runtime"
    invalid = client.post(
        f"/api/identities/{identity_id}/snapshots",
        json={"policy_document": {"Statement": []}},
    )
    assert invalid.status_code == 422
    detail = client.post(
        f"/api/identities/{identity_id}/snapshots",
        json={"policy_document": {
            "Statement": {"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"},
        }},
    )
    assert detail.status_code == 200
    assert detail.json()["baseline_required"] is True
    assert detail.json()["comparison"] is None
    assert client.get("/api/findings").json()["total"] == 0


def test_operator_can_register_local_identity_and_use_it_for_drift_review(client):
    registered = client.post("/api/identities", json={
        "name": "manual-worker", "identity_type": "workload",
        "environment": "development", "owner": "Platform",
    })
    assert registered.status_code == 201
    identity = registered.json()
    assert identity["provider"] == "local"
    assert identity["latest_snapshot"] is None

    policy = {"Statement": {
        "Effect": "Allow", "Action": "sqs:ReceiveMessage", "Resource": "arn:aws:sqs:local:queue",
    }}
    snapshot = client.post(f"/api/identities/{identity['id']}/snapshots", json={
        "label": "Initial policy", "policy_document": policy,
    })
    assert snapshot.status_code == 200
    assert snapshot.json()["baseline_required"] is True
    baseline = client.post(f"/api/identities/{identity['id']}/baseline", json={})
    assert baseline.status_code == 200
    assert baseline.json()["baseline"]["grant_count"] == 1


def _policy(*statements):
    return {"Version": "2012-10-17", "Statement": list(statements)}


def _allow(action, resource, **extra):
    return {"Effect": "Allow", "Action": action, "Resource": resource, **extra}


def _run_policy_comparison(client, baseline_policy, current_policy):
    identity = client.post("/api/identities", json={
        "name": "drift-matrix-worker", "identity_type": "workload",
        "environment": "test", "owner": "IAM tests",
    })
    assert identity.status_code == 201
    identity_id = identity.json()["id"]
    first = client.post(f"/api/identities/{identity_id}/snapshots", json={
        "label": "matrix baseline source", "policy_document": baseline_policy,
    })
    assert first.status_code == 200
    baseline = client.post(f"/api/identities/{identity_id}/baseline", json={})
    assert baseline.status_code == 200
    current = client.post(f"/api/identities/{identity_id}/snapshots", json={
        "label": "matrix changed policy", "policy_document": current_policy,
    })
    assert current.status_code == 200
    return current.json()


@pytest.mark.parametrize(("action", "resource", "risk_level", "expected_rules"), [
    ("s3:GetObject", "arn:aws:s3:::example-bucket/item", "low", {"IAM-ALLOW-ADDED"}),
    ("s3:PutObject", "arn:aws:s3:::example-bucket/item", "low", {"IAM-ALLOW-ADDED", "IAM-DATA-WRITE"}),
    ("s3:DeleteObject", "arn:aws:s3:::example-bucket/item", "medium", {"IAM-ALLOW-ADDED", "IAM-DESTRUCTIVE-WRITE"}),
    ("s3:*", "arn:aws:s3:::example-bucket/*", "high", {
        "IAM-ALLOW-ADDED", "IAM-WILDCARD-ACTION", "IAM-WILDCARD-RESOURCE",
    }),
    ("*", "*", "critical", {
        "IAM-ALLOW-ADDED", "IAM-WILDCARD-ACTION", "IAM-WILDCARD-RESOURCE", "IAM-PRIVILEGED-ACTION",
    }),
    ("secretsmanager:GetSecretValue", "arn:aws:secretsmanager:local:secret:prod/*", "high", {
        "IAM-ALLOW-ADDED", "IAM-WILDCARD-RESOURCE", "IAM-SENSITIVE-SECRET-READ", "IAM-SENSITIVE-RESOURCE",
    }),
    ("iam:PassRole", "arn:aws:iam::111122223333:role/worker", "medium", {
        "IAM-ALLOW-ADDED", "IAM-PRIVILEGED-ACTION",
    }),
    ("iam:AttachRolePolicy", "arn:aws:iam::111122223333:role/worker", "medium", {
        "IAM-ALLOW-ADDED", "IAM-PRIVILEGED-ACTION",
    }),
])
def test_added_permission_detection_matrix(client, action, resource, risk_level, expected_rules):
    baseline = _policy(_allow("logs:PutLogEvents", "arn:aws:logs:local:log-group:app:*"))
    current = _policy(
        _allow("logs:PutLogEvents", "arn:aws:logs:local:log-group:app:*"),
        _allow(action, resource),
    )

    result = _run_policy_comparison(client, baseline, current)
    comparison = result["comparison"]

    assert comparison["added_permissions"] == [{"action": action.lower(), "resource": resource}]
    assert comparison["removed_permissions"] == []
    assert result["finding"]["risk_level"] == risk_level
    assert set(result["finding"]["triggered_rules"]) == expected_rules
    assert result["finding"]["risk_reason"]
    assert result["finding"]["potential_security_impact"]
    assert result["finding"]["recommended_remediation"]
    assert result["finding"]["triggered_rules"]


def test_permission_removal_is_recorded_without_being_scored_as_a_threat(client):
    existing = _allow("s3:DeleteObject", "arn:aws:s3:::example-bucket/*")
    retained = _allow("logs:PutLogEvents", "arn:aws:logs:local:log-group:app:*")
    result = _run_policy_comparison(client, _policy(retained, existing), _policy(retained))

    assert result["comparison"]["removed_permissions"] == [
        {"action": "s3:deleteobject", "resource": "arn:aws:s3:::example-bucket/*"},
    ]
    assert result["comparison"]["risk_score"] == 0
    assert "IAM-ALLOW-REMOVED" in result["comparison"]["triggered_rules"]


def test_resource_expansion_is_flagged_and_resource_reduction_is_not_a_threat(client):
    action = "s3:GetObject"
    narrow = "arn:aws:s3:::example-bucket/public/*"
    broad = "arn:aws:s3:::example-bucket/*"
    expanded = _run_policy_comparison(client, _policy(_allow(action, narrow)), _policy(_allow(action, broad)))
    assert expanded["comparison"]["added_permissions"] == [{"action": action.lower(), "resource": broad}]
    assert expanded["comparison"]["scope_expansions"] == [{
        "from": {"action": action.lower(), "resource": narrow},
        "to": {"action": action.lower(), "resource": broad},
    }]
    assert expanded["comparison"]["risk_score"] > 0
    assert "IAM-WILDCARD-RESOURCE" in expanded["comparison"]["triggered_rules"]
    assert "IAM-RESOURCE-SCOPE-EXPANDED" in expanded["comparison"]["triggered_rules"]

    reduced = _run_policy_comparison(client, _policy(_allow(action, broad)), _policy(_allow(action, narrow)))
    assert reduced["comparison"]["scope_reductions"] == [{
        "from": {"action": action.lower(), "resource": broad},
        "to": {"action": action.lower(), "resource": narrow},
    }]
    assert reduced["comparison"]["risk_score"] == 0
    assert "IAM-RESOURCE-SCOPE-REDUCED" in reduced["comparison"]["triggered_rules"]


def test_policy_statement_modification_and_condition_changes_are_distinguished(client):
    resource = "arn:aws:s3:::example-bucket/*"
    original = _allow("s3:GetObject", resource, Condition={"StringEquals": {"aws:PrincipalTag/team": "blue"}})
    modified = _allow("s3:PutObject", resource, Condition={"StringEquals": {"aws:PrincipalTag/team": "blue"}})
    statement_change = _run_policy_comparison(client, _policy(original), _policy(modified))
    assert statement_change["comparison"]["added_permissions"] == [
        {"action": "s3:putobject", "resource": resource,
         "condition": {"StringEquals": {"aws:PrincipalTag/team": "blue"}}},
    ]
    assert statement_change["comparison"]["removed_permissions"][0]["action"] == "s3:getobject"

    changed_condition = _allow("s3:GetObject", resource, Condition={"StringEquals": {"aws:PrincipalTag/team": "green"}})
    condition_change = _run_policy_comparison(client, _policy(original), _policy(changed_condition))
    comparison = condition_change["comparison"]
    assert comparison["condition_changes"] == [{
        "action": "s3:getobject", "resource": resource,
        "from": {"StringEquals": {"aws:PrincipalTag/team": "blue"}},
        "to": {"StringEquals": {"aws:PrincipalTag/team": "green"}},
    }]
    assert "IAM-CONDITION-CHANGED" in comparison["triggered_rules"]


def test_json_format_action_case_and_array_products_do_not_create_false_drift(client):
    resource_a = "arn:aws:s3:::example-bucket/a"
    resource_b = "arn:aws:s3:::example-bucket/b"
    baseline = _policy(_allow(
        ["s3:GetObject", "s3:PutObject"], [resource_a, resource_b],
        Condition={"StringEquals": {"aws:PrincipalTag/team": "blue", "aws:PrincipalTag/app": "worker"}},
    ))
    current = {"Statement": [{
        "Resource": [resource_b, resource_a],
        "Condition": {"StringEquals": {"aws:PrincipalTag/app": "worker", "aws:PrincipalTag/team": "blue"}},
        "Action": ["S3:PUTOBJECT", "S3:GETOBJECT"], "Effect": "Allow",
    }], "Version": "2012-10-17"}
    unchanged = _run_policy_comparison(client, baseline, current)
    assert unchanged["comparison"]["added_permissions"] == []
    assert unchanged["comparison"]["removed_permissions"] == []
    assert unchanged["finding"] is None

    multiple = _run_policy_comparison(
        client,
        _policy(_allow("logs:PutLogEvents", "arn:aws:logs:local:log-group:app:*")),
        _policy(
            _allow("logs:PutLogEvents", "arn:aws:logs:local:log-group:app:*"),
            _allow(["s3:GetObject", "s3:PutObject"], [resource_a, resource_b]),
            _allow("sqs:ReceiveMessage", "arn:aws:sqs:local:queue"),
        ),
    )
    assert len(multiple["comparison"]["added_permissions"]) == 5


def test_explicit_deny_is_separate_from_allow_permissions_and_guardrail_removal_is_scored(client):
    allow = _allow("s3:GetObject", "arn:aws:s3:::example-bucket/*")
    deny = {"Effect": "Deny", "Action": "s3:DeleteObject", "Resource": "*"}
    added_deny = _run_policy_comparison(client, _policy(allow), _policy(allow, deny))
    assert added_deny["comparison"]["added_permissions"] == []
    assert added_deny["comparison"]["added_denials"] == [{"action": "s3:deleteobject", "resource": "*"}]
    assert added_deny["comparison"]["risk_score"] == 0
    assert "IAM-DENY-ADDED" in added_deny["comparison"]["triggered_rules"]

    removed_deny = _run_policy_comparison(client, _policy(allow, deny), _policy(allow))
    assert removed_deny["comparison"]["removed_denials"] == [{"action": "s3:deleteobject", "resource": "*"}]
    assert "IAM-DENY-REMOVED" in removed_deny["comparison"]["triggered_rules"]


def test_all_demo_scenarios_match_their_declared_expectations_and_reset_is_scoped(client):
    unrelated = client.post("/api/identities", json={
        "name": "keep-me", "identity_type": "workload", "environment": "test", "owner": "QA",
    }).json()
    listed = client.get("/api/demo/scenarios")
    assert listed.status_code == 200
    scenarios = listed.json()["items"]
    assert listed.json()["synthetic"] is True
    assert len(scenarios) == 5
    for scenario in scenarios:
        result = client.post(f"/api/demo/scenarios/{scenario['id']}/run")
        assert result.status_code == 200
        comparison = result.json()["comparison"]
        expected = scenario["expected"]
        for field in ("added_permissions", "removed_permissions", "added_denials", "removed_denials",
                      "risk_score", "risk_level", "triggered_rules"):
            assert comparison[field] == expected[field], f"{scenario['id']} mismatch for {field}"
        assert result.json()["identity"]["provider"] == "synthetic"
        if expected["triggered_rules"] == ["IAM-NO-DRIFT"]:
            assert result.json()["finding"] is None
        else:
            assert result.json()["finding"] is not None

    audit_before_reset = client.get("/api/audit").json()
    assert any(item["action"] == "iam.demo_scenario.run" for item in audit_before_reset["items"])
    assert client.post("/api/demo/reset", json={"confirm": "RESET_DEMO_SCENARIOS"}).status_code == 200
    remaining = client.get("/api/identities").json()
    assert any(item["id"] == unrelated["id"] for item in remaining["items"])
    assert all(item.get("source") != "synthetic scenario" for item in remaining["items"])
    audit_after_reset = client.get("/api/audit").json()
    assert any(item["action"] == "iam.demo_scenario.run" for item in audit_after_reset["items"])


def test_workflow_persists_finding_review_and_dashboard_metrics_after_restart(tmp_path, monkeypatch):
    from fastapi.testclient import TestClient
    from app.main import create_app

    monkeypatch.setenv("AEGIS_MODEL_DIR", str(tmp_path / "no-models"))
    database_url = f"sqlite:///{tmp_path / 'persistent.db'}"
    baseline = _policy(_allow("logs:PutLogEvents", "arn:aws:logs:local:log-group:app:*"))
    current = _policy(
        _allow("logs:PutLogEvents", "arn:aws:logs:local:log-group:app:*"),
        _allow("*", "*"),
    )
    with TestClient(create_app(database_url, seed=False)) as first_run:
        result = _run_policy_comparison(first_run, baseline, current)
        finding_id = result["finding"]["id"]
        assert first_run.patch(f"/api/findings/{finding_id}", json={"status": "approved"}).status_code == 200
        dashboard = first_run.get("/api/dashboard").json()
        assert dashboard["total_findings"] == 1
        assert dashboard["pending_reviews"] == 0
        assert dashboard["high_risk_findings"] == 1
        assert dashboard["risk_distribution"]["critical"] == 1
        assert dashboard["recent_identity_changes"]

    with TestClient(create_app(database_url, seed=False)) as reopened:
        finding = reopened.get(f"/api/findings/{finding_id}")
        assert finding.status_code == 200
        assert finding.json()["status"] == "approved"
        assert reopened.get("/api/dashboard").json()["total_findings"] == 1


def test_iam_migrations_preserve_existing_soc_records(tmp_path):
    import json
    from alembic import command
    from alembic.config import Config
    from sqlalchemy import create_engine, text
    from app.db import ROOT
    from app.main import create_app
    from fastapi.testclient import TestClient

    database_url = f"sqlite:///{tmp_path / 'legacy-soc.db'}"
    engine = create_engine(database_url)
    config = Config(str(ROOT / "backend" / "alembic.ini"))
    config.set_main_option("script_location", str(ROOT / "backend" / "migrations"))
    with engine.begin() as connection:
        config.attributes["connection"] = connection
        command.upgrade(config, "0001")
        connection.execute(text(
            "INSERT INTO events (event_id, timestamp, source_type, host_id, data) "
            "VALUES ('legacy-event', '2026-01-01 00:00:00', 'network', 'legacy-host', :data)"
        ), {"data": json.dumps({"kept": True})})
        connection.execute(text(
            "INSERT INTO incidents (id, title, entity, first_seen, last_seen, status, assignee, severity, risk, data) "
            "VALUES ('legacy-incident', 'Legacy incident', 'legacy-host', '2026-01-01 00:00:00', "
            "'2026-01-01 00:00:00', 'open', '', 'low', 0.1, :data)"
        ), {"data": json.dumps({"kept": True})})
        connection.execute(text(
            "INSERT INTO detections (id, event_id, incident_id, detector, score, data) "
            "VALUES ('legacy-detection', 'legacy-event', 'legacy-incident', 'legacy-rule', 0.5, :data)"
        ), {"data": json.dumps({"kept": True})})
    engine.dispose()

    with TestClient(create_app(database_url, seed=False)):
        pass

    engine = create_engine(database_url)
    with engine.connect() as connection:
        for table, expected_id in (
            ("events", "legacy-event"),
            ("incidents", "legacy-incident"),
            ("detections", "legacy-detection"),
        ):
            assert connection.execute(
                text(f"SELECT COUNT(*) FROM {table} WHERE id = :id" if table != "events"
                     else "SELECT COUNT(*) FROM events WHERE event_id = :id"),
                {"id": expected_id},
            ).scalar_one() == 1
        assert connection.execute(text("SELECT version_num FROM alembic_version")).scalar_one() == "0006"
    engine.dispose()
