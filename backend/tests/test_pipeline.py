import json
from datetime import datetime, timedelta, timezone

import pytest


def event(event_id="test_001", **changes):
    value = {"event_id": event_id, "timestamp": datetime.now(timezone.utc).isoformat(),
             "source_type": "auth", "host_id": "host-test", "user_id": "user-test",
             "src_ip": "192.0.2.10", "dst_ip": "198.51.100.20",
             "event_name": "sign_in", "features": {"failed_attempts": 12}}
    return {**value, **changes}


def ingest(client, rows):
    response = client.post("/api/events/ingest", json={"events": rows})
    assert response.status_code == 200, response.text
    return response.json()


def test_ingestion_correlation_provenance_and_explanation(client):
    first = event()
    second = event("test_002", timestamp=(datetime.now(timezone.utc) + timedelta(minutes=5)).isoformat())
    with client.websocket_connect("/api/stream") as ws:
        assert ws.receive_json()["type"] == "connected"
        result = ingest(client, [first, second])
        assert ws.receive_json()["accepted"] == 2
    assert result["accepted"] == 2
    incidents = client.get("/api/incidents").json()["items"]
    assert len(incidents) == 1
    incident = client.get(f"/api/incidents/{incidents[0]['id']}").json()
    assert incident["event_count"] == 2
    assert len(incident["events"]) == 2
    assert abs(sum(incident["components"].values()) - incident["risk"]) < .01
    graph = client.get("/api/graph", params={"incident_id": incident["id"]}).json()
    assert graph["edges"]
    assert {e for edge in graph["edges"] for e in edge["evidence"]} == {"test_001", "test_002"}
    summary = client.post(f"/api/investigations/{incident['id']}/explain").json()
    assert summary["mode"] == "deterministic-evidence-summary"
    assert {e for claim in summary["claims"] for e in claim["event_ids"]} == {"test_001", "test_002"}


def test_duplicate_ids_are_idempotent(client):
    result = ingest(client, [event(), event()])
    assert result["accepted"] == 1
    assert result["duplicates"] == ["test_001"]
    assert client.get("/api/incidents").json()["items"][0]["event_count"] == 1


def test_incident_updates_and_sanitized_export(client):
    incident = ingest(client, [event()])["incidents"][0]["id"]
    result = client.patch(f"/api/incidents/{incident}", json={"status": "acknowledged", "assignee": "Operator", "note": "Check account owner."})
    assert result.json()["notes"][0]["text"] == "Check account owner."
    assert result.json()["status"] == "acknowledged"
    report = client.get(f"/api/incidents/{incident}/report")
    assert report.status_code == 200
    assert "host-test" not in report.text and "user-test" not in report.text
    assert "192.0.2.10" not in report.text and "Check account owner" not in report.text
    assert "test_001" in report.text


def test_response_requires_exact_approval_and_never_acts_live(client):
    incident = ingest(client, [event()])["incidents"][0]["id"]
    body = {"incident_id": incident, "action": "isolate_host"}
    preview = client.post("/api/responses/preview", json=body).json()
    assert preview["dry_run"] is True
    assert client.post("/api/responses/execute", json=body).status_code == 403
    assert client.post("/api/responses/execute", json={**body, "approved": True}).status_code == 403
    result = client.post("/api/responses/execute", json={**body, "approved": True, "confirmation": preview["required_confirmation"]})
    assert result.json()["result"] == "simulated"
    assert result.json()["dry_run"] is True
    assert client.post("/api/responses/execute", json={**body, "adapter": "shell"}).status_code == 422
    assert any(a["action"] == "response.denied" for a in client.get("/api/audit").json()["items"])


def test_import_preview_mixed_jsonl_and_csv_mapping(client):
    payload = (json.dumps(event()) + "\n{bad json\n" + json.dumps({"foo": "bar"})).encode()
    files = {"file": ("sample.jsonl", payload, "application/x-ndjson")}
    preview = client.post("/api/events/import", files=files).json()
    assert (preview["valid"], preview["invalid"]) == (1, 2)
    assert client.get("/api/events").json()["total"] == 0
    actual = client.post("/api/events/import", files=files, data={"preview": "false"}).json()
    assert actual["accepted"] == 1
    csv = f"when,source_type,host_id,event_name,feature.bytes_out\n{datetime.now(timezone.utc).isoformat()},network,csv-host,connection,65000000\n"
    imported = client.post("/api/events/import", files={"file": ("sample.csv", csv)},
                           data={"preview": "false", "mapping": '{"when":"timestamp"}'}).json()
    assert imported["accepted"] == 1
    assert imported["events"][0]["features"]["bytes_out"] == 65000000


@pytest.mark.parametrize("changes", [
    {"timestamp": "2026-01-01T10:00:00"},
    {"features": {"asset_criticality": "oops"}},
    {"features": {"bytes_out": -1}},
    {"features": {"suspicious_process": "yes"}},
    {"features": {"password": "do-not-store"}},
    {"source_type": "unknown"},
])
def test_rejects_invalid_or_sensitive_telemetry(client, changes):
    result = client.post("/api/events/ingest", json={"events": [event(**changes)]})
    assert result.status_code == 422
    assert client.get("/api/events").json()["total"] == 0


def test_import_limits_and_host_origin_guards(client):
    assert client.post("/api/events/import", files={"file": ("attack.py", b"pass")}).status_code == 422
    assert client.post("/api/events/import", files={"file": ("a.csv", b"bad")}, data={"mapping": "[]"}).status_code == 422
    assert client.post("/api/events/import", files={"file": ("a.jsonl", b"x" * (5 * 1024 * 1024 + 1))}).status_code == 413
    assert client.get("/api/health", headers={"Origin": "https://untrusted.example"}).status_code == 403
    assert client.get("/api/health", headers={"Host": "untrusted.example"}).status_code == 400


def test_time_window_is_not_random_row_correlation(client):
    old = datetime.now(timezone.utc) - timedelta(hours=2)
    ingest(client, [event(timestamp=old.isoformat()), event("test_002")])
    assert client.get("/api/incidents").json()["total"] == 2
    assert client.get("/api/events", params={"hours": 1}).json()["total"] == 1
    assert client.get("/api/events", params={"q": "%"}).json()["total"] == 0
    assert client.get("/api/events", params={"page": 0}).status_code == 422


def test_model_absence_and_retention_preserve_evidence(client):
    models = client.get("/api/models/status").json()["items"]
    assert models[0]["ready"] is True
    assert all(not m["ready"] for m in models[1:])
    past = (datetime.now(timezone.utc) - timedelta(days=40)).isoformat()
    ingest(client, [event("old-detection", timestamp=past), event("old-benign", timestamp=past, features={})])
    result = client.post("/api/settings/retention", params={"confirm": "DELETE_EXPIRED"}).json()
    assert result["removed"] == 1
    assert result["incident_evidence_preserved"] is True
    assert client.get("/api/events", params={"hours": 8760}).json()["total"] == 1


def test_missing_numeric_values_remain_valid_and_audit_times_are_utc(client):
    result = ingest(client, [event(features={"failed_attempts": 15, "bytes_out": None, "asset_criticality": None})])
    assert result["accepted"] == 1
    assert result["incidents"][0]["components"]["asset_criticality"] == 7.5
    assert client.get("/api/audit").json()["items"][0]["at"].endswith("+00:00")


def test_risk_configuration_validates_and_applies_to_new_events(client):
    assert client.patch("/api/settings/risk", json={"detector_weight": 1, "asset_weight": .2, "correlation_weight": .1}).status_code == 422
    assert client.patch("/api/settings/risk", json={"detector_weight": 1, "asset_weight": 0, "correlation_weight": 0}).status_code == 200
    result = ingest(client, [event()])
    assert result["incidents"][0]["risk"] == 78
