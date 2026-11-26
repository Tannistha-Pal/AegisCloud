import asyncio
import csv
import json
import logging
import os
from contextlib import asynccontextmanager
from datetime import timedelta
from pathlib import Path
from typing import Literal

from alembic import command
from alembic.config import Config
from fastapi import FastAPI, File, Form, HTTPException, Query, Request, UploadFile, WebSocket, WebSocketDisconnect
from fastapi.middleware.trustedhost import TrustedHostMiddleware
from fastapi.responses import JSONResponse, Response
from sqlalchemy import func, select, text
from sqlalchemy.exc import IntegrityError
from starlette.concurrency import run_in_threadpool

from .db import AuditLog, Detection, Event, Incident, ResponseAction, ROOT, Setting, database, iso_utc, utcnow
from .detectors import ModelRegistry
from .repository import audit, detail, event_query, identifier, incident_dict, paginate
from .schemas import IngestRequest, IncidentPatch, ResponseRequest, RiskConfig, SettingsPatch
from .services import demo_events, explain, graph_data, ingest, overview, parse_import

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
logger = logging.getLogger("aegiscloud")
MAX_BODY = 5 * 1024 * 1024
LOCAL_ORIGINS = {"http://127.0.0.1:5173", "http://localhost:5173", "http://127.0.0.1:8000", "http://localhost:8000"}


class BodyLimit:
    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        length = 0
        chunks = []
        while True:
            message = await receive()
            if message["type"] == "http.disconnect":
                return
            length += len(message.get("body", b""))
            if length > MAX_BODY:
                return await JSONResponse({"detail": "Request exceeds 5 MiB"}, status_code=413)(scope, receive, send)
            chunks.append(message.get("body", b""))
            if not message.get("more_body", False):
                break
        delivered = False

        async def replay():
            nonlocal delivered
            if not delivered:
                delivered = True
                return {"type": "http.request", "body": b"".join(chunks), "more_body": False}
            return await receive()

        await self.app(scope, replay, send)


class Hub:
    def __init__(self):
        self.clients = set()

    def publish(self, message):
        for queue in tuple(self.clients):
            if queue.full():
                queue.get_nowait()
                message = {**message, "resync_required": True}
            queue.put_nowait(message)


def migrate(engine):
    cfg = Config(str(ROOT / "backend" / "alembic.ini"))
    cfg.set_main_option("script_location", str(ROOT / "backend" / "migrations"))
    with engine.begin() as connection:
        cfg.attributes["connection"] = connection
        command.upgrade(cfg, "head")


def create_app(database_url=None, seed=None):
    engine, sessions = database(database_url)
    registry = ModelRegistry()
    hub = Hub()

    @asynccontextmanager
    async def lifespan(app):
        await run_in_threadpool(migrate, engine)
        with sessions() as session:
            if (seed if seed is not None else os.getenv("AEGIS_SEED_DEMO", "true").lower() == "true"):
                if session.scalar(select(func.count()).select_from(Event)) == 0:
                    ingest(session, demo_events(), registry)
            if not session.get(Setting, "retention"):
                session.add(Setting(key="retention", data={"days": 30}))
                session.commit()
        app.state.engine = engine
        yield
        engine.dispose()

    app = FastAPI(title="AegisCloud AI", version="1.0.0", lifespan=lifespan)
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=["127.0.0.1", "localhost", "testserver"])
    app.add_middleware(BodyLimit)

    @app.middleware("http")
    async def local_session(request: Request, call_next):
        origin = request.headers.get("origin")
        if origin and origin not in LOCAL_ORIGINS:
            return JSONResponse({"detail": "Only same-device local origins are allowed"}, status_code=403)
        if request.headers.get("sec-fetch-site") == "cross-site":
            return JSONResponse({"detail": "Cross-site requests are not allowed"}, status_code=403)
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Cache-Control"] = "no-store"
        return response

    @app.exception_handler(IntegrityError)
    async def conflict_handler(request, exc):
        logger.warning("Database conflict: %s", type(exc).__name__)
        return JSONResponse({"detail": "Concurrent update conflicts with stored data. Refresh and retry."}, status_code=409)

    def require_incident(session, item_id):
        incident = session.get(Incident, item_id)
        if not incident:
            raise HTTPException(404, "Incident not found")
        return incident

    @app.get("/api/health")
    def health():
        with sessions() as session:
            session.execute(text("SELECT 1"))
        return {"status": "ok", "database": "ready", "session": "local-analyst",
                "authentication": "Single-device local session; no multi-user authentication",
                "models": registry.status(), "live_responses_enabled": False}

    @app.get("/api/overview")
    def get_overview(hours: int = Query(24, ge=1, le=8760)):
        with sessions() as session:
            return overview(session, utcnow() - timedelta(hours=hours))

    @app.get("/api/events")
    def events(q: str = Query("", max_length=150), source: Literal["network", "endpoint", "auth", "system"] | None = None,
               hours: int = Query(24, ge=1, le=8760), page: int = Query(1, ge=1), size: int = Query(50, ge=1, le=200)):
        with sessions() as session:
            total, rows = paginate(session, event_query(q, source, utcnow() - timedelta(hours=hours)).order_by(Event.timestamp.desc()), page, size)
            return {"items": [e.data for e in rows], "total": total, "page": page, "size": size}

    @app.post("/api/events/ingest")
    async def ingest_events(body: IngestRequest):
        def persist():
            with sessions() as session:
                return ingest(session, body.events, registry)
        result = await run_in_threadpool(persist)
        hub.publish({"type": "ingest", **result})
        return result

    @app.post("/api/events/import")
    async def import_events(file: UploadFile = File(...), preview: bool = Form(True), mapping: str = Form("{}")):
        content = await file.read(MAX_BODY + 1)
        if len(content) > MAX_BODY:
            raise HTTPException(413, "File exceeds 5 MiB")
        try:
            column_mapping = json.loads(mapping)
            if not isinstance(column_mapping, dict) or not all(isinstance(k, str) and isinstance(v, str) for k, v in column_mapping.items()):
                raise ValueError("mapping must be a JSON object of source column -> destination column")
            valid, errors = parse_import(content, file.filename or "", column_mapping)
        except (ValueError, UnicodeDecodeError, csv.Error) as exc:
            raise HTTPException(422, str(exc)) from exc
        result = {"preview": preview, "valid": len(valid), "invalid": len(errors), "errors": errors[:100],
                  "sample": [e.model_dump(mode="json") for e in valid[:5]], "errors_truncated": len(errors) > 100}
        if not preview and valid:
            def persist():
                with sessions() as session:
                    return ingest(session, valid, registry)
            imported = await run_in_threadpool(persist)
            hub.publish({"type": "ingest", **imported})
            result.update(imported)
        return result

    @app.get("/api/alerts")
    def alerts(page: int = Query(1, ge=1), size: int = Query(50, ge=1, le=200),
               severity: Literal["low", "medium", "high", "critical"] | None = None, hours: int = Query(24, ge=1, le=8760)):
        with sessions() as session:
            query = select(Detection).join(Event).join(Incident, Incident.id == Detection.incident_id).where(
                Event.timestamp >= utcnow() - timedelta(hours=hours))
            if severity:
                query = query.where(Incident.severity == severity)
            total, rows = paginate(session, query.order_by(Event.timestamp.desc()), page, size)
            return {"items": [d.data for d in rows], "total": total}

    @app.get("/api/incidents")
    def incidents(page: int = Query(1, ge=1), size: int = Query(50, ge=1, le=200),
                  severity: Literal["low", "medium", "high", "critical"] | None = None,
                  q: str = Query("", max_length=150), hours: int = Query(24, ge=1, le=8760)):
        with sessions() as session:
            query = select(Incident).where(Incident.last_seen >= utcnow() - timedelta(hours=hours))
            if severity:
                query = query.where(Incident.severity == severity)
            if q:
                query = query.where(Incident.title.contains(q, autoescape=True) | Incident.entity.contains(q, autoescape=True))
            total, rows = paginate(session, query.order_by(Incident.last_seen.desc()), page, size)
            return {"items": [incident_dict(i) for i in rows], "total": total}

    @app.get("/api/incidents/{item_id}")
    def incident_detail(item_id: str):
        with sessions() as session:
            return detail(session, require_incident(session, item_id))

    @app.patch("/api/incidents/{item_id}")
    def patch_incident(item_id: str, body: IncidentPatch):
        with sessions() as session:
            item = require_incident(session, item_id)
            if body.status is not None:
                item.status = body.status
            if body.assignee is not None:
                item.assignee = body.assignee
            if body.note is not None:
                item.data = {**item.data, "notes": [*item.data["notes"], {"text": body.note, "actor": "local-analyst", "at": utcnow().isoformat()}]}
            audit(session, "incident.update", {"incident_id": item_id, **body.model_dump(exclude_none=True)})
            session.commit()
            return detail(session, item)

    @app.get("/api/incidents/{item_id}/report")
    def report(item_id: str):
        with sessions() as session:
            item = require_incident(session, item_id)
            value = detail(session, item)
            sanitized = {
                "id": item.id, "severity": item.severity, "status": item.status, "risk": item.risk,
                "limitations": "Sanitized report: host/user/IP values, raw references, free-text notes and feature values are omitted.",
                "events": [{"event_id": e["event_id"], "timestamp": e["timestamp"], "source_type": e["source_type"]} for e in value["events"]],
                "detections": [{k: d[k] for k in ("id", "detector", "model_version", "score", "evidence")} for d in value["detections"]],
            }
            audit(session, "incident.export", {"incident_id": item_id})
            session.commit()
            return JSONResponse(sanitized, headers={"Content-Disposition": f'attachment; filename="{item.id}-report.json"'})

    @app.get("/api/graph")
    def graph(incident_id: str | None = None):
        with sessions() as session:
            if incident_id:
                require_incident(session, incident_id)
            return graph_data(session, incident_id)

    @app.get("/api/models/status")
    def models():
        return {"items": registry.status(), "fallback": "Rules remain active; no synthetic ML performance metrics"}

    @app.post("/api/investigations/{item_id}/explain")
    def explanation(item_id: str):
        with sessions() as session:
            item = require_incident(session, item_id)
            value = explain(session, item)
            audit(session, "investigation.explain", {"incident_id": item_id, "mode": value["mode"]})
            session.commit()
            return value

    @app.post("/api/responses/preview")
    def preview_response(body: ResponseRequest):
        with sessions() as session:
            item = require_incident(session, body.incident_id)
            return {"adapter": "simulation", "dry_run": True, "action": body.action,
                    "target": item.entity, "incident_id": item.id, "required_confirmation": f"SIMULATE {item.id}",
                    "impact": "Audit record only. No host, account, network or cloud configuration is changed."}

    @app.post("/api/responses/execute")
    def execute_response(body: ResponseRequest):
        with sessions() as session:
            item = require_incident(session, body.incident_id)
            if not body.approved or body.confirmation != f"SIMULATE {item.id}":
                audit(session, "response.denied", {"incident_id": item.id, "reason": "Explicit approval and exact confirmation required"})
                session.commit()
                raise HTTPException(403, "Explicit approval and exact confirmation are required, even for simulation")
            data = {"action": body.action, "adapter": "simulation", "dry_run": True, "result": "simulated",
                    "operator": "local-analyst", "incident_id": item.id, "target": item.entity}
            response_id = identifier("rsp")
            session.add(ResponseAction(id=response_id, incident_id=item.id, data=data))
            audit(session, "response.simulated", {**data, "response_id": response_id})
            session.commit()
            return {"id": response_id, **data}

    @app.get("/api/audit")
    def audit_logs(page: int = Query(1, ge=1), size: int = Query(50, ge=1, le=200)):
        with sessions() as session:
            total, rows = paginate(session, select(AuditLog).order_by(AuditLog.timestamp.desc()), page, size)
            return {"items": [{"id": a.id, "at": iso_utc(a.timestamp), "action": a.action, "actor": a.actor, "data": a.data} for a in rows], "total": total}

    @app.get("/api/settings")
    def settings():
        with sessions() as session:
            retention = session.get(Setting, "retention")
            risk = session.get(Setting, "risk")
            return {"retention_days": retention.data["days"], "risk": risk.data if risk else RiskConfig().model_dump(),
                    "mode": "Local analyst / rules + optional trusted models", "live_response": False}

    @app.patch("/api/settings")
    def update_settings(body: SettingsPatch):
        with sessions() as session:
            session.get(Setting, "retention").data = {"days": body.retention_days}
            audit(session, "settings.retention", body.model_dump())
            session.commit()
            return {"retention_days": body.retention_days, "notice": "Use Apply retention to remove expired telemetry."}

    @app.patch("/api/settings/risk")
    def update_risk(body: RiskConfig):
        with sessions() as session:
            row = session.get(Setting, "risk")
            if row:
                row.data = body.model_dump()
            else:
                session.add(Setting(key="risk", data=body.model_dump()))
            audit(session, "settings.risk", body.model_dump())
            session.commit()
            return {"risk": body.model_dump(), "notice": "Applies to new detections only; historical incident scores remain unchanged."}

    @app.post("/api/settings/retention")
    def retention(confirm: Literal["DELETE_EXPIRED"] = Query(...)):
        with sessions() as session:
            days = session.get(Setting, "retention").data["days"]
            cutoff = utcnow() - timedelta(days=days)
            # Keep complete incident evidence; remove only old, uncorrelated telemetry.
            protected = {event_id for detection in session.scalars(select(Detection))
                         for event_id in detection.data.get("evidence", [detection.event_id])}
            rows = [row for row in session.scalars(select(Event).where(Event.timestamp < cutoff)) if row.event_id not in protected]
            for row in rows:
                session.delete(row)
            audit(session, "retention.apply", {"removed": len(rows), "days": days, "incident_evidence_preserved": True})
            session.commit()
            return {"removed": len(rows), "incident_evidence_preserved": True}

    @app.post("/api/demo/seed")
    async def seed_demo():
        def persist():
            with sessions() as session:
                return ingest(session, demo_events(), registry)
        result = await run_in_threadpool(persist)
        hub.publish({"type": "ingest", **result})
        return result

    @app.websocket("/api/stream")
    async def stream(ws: WebSocket):
        if ws.headers.get("origin") not in LOCAL_ORIGINS | {None}:
            await ws.close(code=1008)
            return
        await ws.accept()
        queue = asyncio.Queue(maxsize=32)
        hub.clients.add(queue)
        try:
            await ws.send_json({"type": "connected", "message": "Live updates; reconnect/overflow requires REST resync"})
            while True:
                try:
                    message = await asyncio.wait_for(queue.get(), timeout=10)
                    await ws.send_json(message)
                except asyncio.TimeoutError:
                    await ws.send_json({"type": "heartbeat", "at": utcnow().isoformat()})
        except (WebSocketDisconnect, RuntimeError):
            logger.info("Stream client disconnected")
        finally:
            hub.clients.discard(queue)

    return app


app = create_app()
