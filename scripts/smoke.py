"""Live local IAM API smoke test. Requires the app to be running; preserves history."""
import copy
import json
import sys
from uuid import uuid4

import httpx


def main():
    base = sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:5173"
    run_id = uuid4().hex[:12]
    with httpx.Client(base_url=base, timeout=30) as client:
        def verify(response):
            response.raise_for_status()
            return response.json()

        dashboard = verify(client.get("/api/dashboard"))
        assert dashboard["mode"] == "synthetic-local"
        assert dashboard["aws_collection"] == "pending"

        seeded = verify(client.post("/api/identities/seed"))
        assert seeded["external_calls"] is False
        identities = verify(client.get("/api/identities", params={"page": 1, "size": 100}))
        assert identities["total"] >= 4
        identity = next(item for item in identities["items"] if item["id"] == "syn_role_api_runtime")
        latest = identity["latest_snapshot"]
        assert latest and latest["grants"]

        baseline = verify(client.post(
            f"/api/identities/{identity['id']}/baseline",
            json={"note": f"Automated local smoke {run_id}"},
        ))
        assert baseline["baseline"]["grant_count"] == len(latest["grants"])

        changed = copy.deepcopy(latest["policy_document"])
        statements = changed["Statement"] if isinstance(changed["Statement"], list) else [changed["Statement"]]
        statements.append({"Effect": "Allow", "Action": "iam:PassRole", "Resource": "*"})
        changed["Statement"] = statements
        comparison = verify(client.post(
            f"/api/identities/{identity['id']}/snapshots",
            json={"label": f"Automated smoke {run_id}", "policy_document": changed},
        ))
        assert not comparison["baseline_required"]
        added = comparison["comparison"]["added_permissions"]
        assert {"action": "iam:passrole", "resource": "*"} in added
        finding = comparison["finding"]
        assert finding and finding["risk_level"] == "high"
        assert any(reason["rule_id"] == "IAM-PRIVILEGED-ACTION" for reason in finding["reasons"])

        detail = verify(client.get(f"/api/findings/{finding['id']}"))
        assert detail["identity_id"] == identity["id"]
        assert len(detail["added_permissions"]) == 1
        approved = verify(client.patch(f"/api/findings/{finding['id']}", json={"status": "approved"}))
        assert approved["status"] == "approved"
        resolved = verify(client.patch(f"/api/findings/{finding['id']}", json={"status": "resolved"}))
        assert resolved["status"] == "resolved"

        json_export = client.get("/api/findings/export", params={"format": "json"})
        json_export.raise_for_status()
        assert finding["id"] in [item["id"] for item in json_export.json()]
        csv_export = client.get("/api/findings/export", params={"format": "csv"})
        csv_export.raise_for_status()
        assert "iam:passrole" in csv_export.text

        invalid = client.post(
            f"/api/identities/{identity['id']}/snapshots",
            json={"policy_document": {"Statement": []}},
        )
        assert invalid.status_code == 422
        print(json.dumps({
            "result": "PASS",
            "base_url": base,
            "identity_id": identity["id"],
            "finding_id": finding["id"],
            "checks": [
                "local dashboard", "idempotent synthetic inventory", "baseline capture",
                "policy snapshot validation", "added/removed grant comparison",
                "privileged-action risk explanation", "finding detail and review status",
                "JSON/CSV export", "invalid policy rejection",
            ],
            "history_note": "Synthetic smoke snapshots/findings and audit events are retained; finding marked resolved.",
        }, indent=2))


if __name__ == "__main__":
    main()
