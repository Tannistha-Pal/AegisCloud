"""Reproducible live API/proxy/WebSocket smoke test. Starts no services itself."""
import asyncio
import json
import sys
from datetime import datetime, timezone
from uuid import uuid4

import httpx
import websockets


async def main():
    base = sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:5173"
    event_id = f"smoke_{uuid4().hex[:12]}"
    async with httpx.AsyncClient(base_url=base, timeout=30) as client:
        def verify(response):
            response.raise_for_status()
            return response.json()
        health = verify(await client.get("/api/health"))
        assert health["status"] == "ok" and not health["live_responses_enabled"]
        async with websockets.connect(base.replace("http", "ws", 1) + "/api/stream", origin=base) as ws:
            assert json.loads(await ws.recv())["type"] == "connected"
            body = {"events": [{"event_id": event_id, "timestamp": datetime.now(timezone.utc).isoformat(),
                              "source_type": "auth", "host_id": event_id, "event_name": "sign_in",
                              "features": {"failed_attempts": 15}, "labels": {"origin": "synthetic-smoke"}}]}
            result = verify(await client.post("/api/events/ingest", json=body))
            assert result["accepted"] == 1
            stream = json.loads(await asyncio.wait_for(ws.recv(), timeout=10))
            assert stream["events"][0]["event_id"] == event_id
        incident_id = result["incidents"][0]["id"]
        detail = verify(await client.get(f"/api/incidents/{incident_id}"))
        assert event_id in [e["event_id"] for e in detail["events"]]
        graph = verify(await client.get("/api/graph", params={"incident_id": incident_id}))
        assert any(event_id in n["evidence"] for n in graph["nodes"])
        summary = verify(await client.post(f"/api/investigations/{incident_id}/explain"))
        assert summary["claims"][0]["event_ids"] == [event_id]
        denied = await client.post("/api/responses/execute", json={"incident_id": incident_id})
        assert denied.status_code == 403
        preview = verify(await client.post("/api/responses/preview", json={"incident_id": incident_id}))
        response = verify(await client.post("/api/responses/execute", json={
            "incident_id": incident_id, "approved": True, "confirmation": preview["required_confirmation"]}))
        assert response["dry_run"] is True
        # Leave smoke evidence visibly closed instead of silently deleting audit history.
        verify(await client.patch(f"/api/incidents/{incident_id}", json={"status": "closed", "note": "Automated synthetic smoke test completed."}))
        print(json.dumps({"result": "PASS", "base_url": base, "event_id": event_id, "incident_id": incident_id,
                          "checks": ["health/proxy", "ingestion", "live WebSocket", "incident", "graph provenance",
                                     "evidence summary", "approval denial", "approved simulation", "status/notes"]}, indent=2))


if __name__ == "__main__":
    asyncio.run(main())
