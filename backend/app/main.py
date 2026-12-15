import asyncio
import csv
import hashlib
import io
import json
import logging
import os
from contextlib import asynccontextmanager
from datetime import datetime, timedelta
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

from .db import (
    AuditLog, AWSCollectionRun, AWSConnection, AWSManagedPolicyVersion, CloudTrailEvent,
    Detection, DriftFinding, Event,
    FindingCloudTrailCorrelation, Identity, Incident, PolicyBaseline, PolicySnapshot,
    ResponseAction, ROOT, Setting, TrustDriftFinding, TrustPolicyBaseline, TrustPolicySnapshot,
    database, iso_utc, utcnow,
)
from .aws_collector import AWSCollectionError, AWSIAMCollector, validate_connection
from .aws_integration import (
    correlate_finding,
    persist_cloudtrail_event,
    persist_role_collection,
)
from .cloudtrail import PRIORITY_EVENTS, extract_cloudtrail_event, parse_cloudtrail_json
from .trust_policy import TrustPolicyError, compare_trust_policies, normalize_trust_policy, trust_document_hash
from .detectors import ModelRegistry
from .iam import (
    PolicyValidationError, baseline_dict, compare_grants, demo_scenarios, finding_dict, identity_dict,
    parse_policy, reset_demo_scenarios, run_demo_scenario, seed_synthetic_identities, snapshot_dict,
)
from .repository import audit, detail, event_query, identifier, incident_dict, paginate
from .schemas import (
    AWSCollectionRequest, AWSConfigRequest, BaselineRequest, DemoResetRequest, DriftFindingPatch,
    IdentityCreate, IngestRequest, IncidentPatch, PolicySnapshotRequest, ResponseRequest, RiskConfig,
    SettingsPatch, TrustBaselineRequest, TrustFindingPatch, TrustSnapshotRequest,
)
from .services import demo_events, explain, graph_data, ingest, overview, parse_import

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
logger = logging.getLogger("aegiscloud")
MAX_BODY = 5 * 1024 * 1024
LOCAL_ORIGINS = {
    "http://127.0.0.1:5173", "http://localhost:5173",
    "http://127.0.0.1:5174", "http://localhost:5174",
    "http://127.0.0.1:8000", "http://localhost:8000",
}


def _spreadsheet_safe_csv_value(value):
    if not isinstance(value, str):
        return value
    formula_candidate = value.lstrip(" \t\r\n\v\f\ufeff")
    if (
        value.startswith(("\t", "\r", "\n", "\v", "\f"))
        or formula_candidate.startswith(("=", "+", "-", "@"))
    ):
        return f"'{value}"
    return value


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
            if (seed if seed is not None else os.getenv("AEGIS_SEED_DEMO", "false").lower() == "true"):
                if session.scalar(select(func.count()).select_from(Event)) == 0:
                    ingest(session, demo_events(), registry)
            if not session.get(Setting, "retention"):
                session.add(Setting(key="retention", data={"days": 30}))
                session.commit()
        app.state.engine = engine
        yield
        engine.dispose()

    app = FastAPI(
        title="AegisCloud Local IAM Drift",
        version="2.0.0",
        description="Loopback-only IAM policy and trust drift review with optional read-only AWS collection.",
        lifespan=lifespan,
    )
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

    def require_identity(session, item_id):
        identity = session.get(Identity, item_id)
        if not identity:
            raise HTTPException(404, "Identity not found")
        return identity

    def require_finding(session, item_id):
        finding = session.get(DriftFinding, item_id)
        if not finding:
            raise HTTPException(404, "Drift finding not found")
        return finding

    @app.get("/api/health")
    def health():
        with sessions() as session:
            session.execute(text("SELECT 1"))
        return {"status": "ok", "database": "ready", "session": "local-analyst",
                "authentication": "Single-device local session; no multi-user authentication",
                "models": registry.status(), "live_responses_enabled": False}

    @app.get("/api/dashboard")
    def iam_dashboard():
        with sessions() as session:
            identity_count = session.scalar(select(func.count()).select_from(Identity)) or 0
            baseline_count = session.scalar(select(func.count()).select_from(
                select(PolicyBaseline.identity_id).distinct().subquery()
            )) or 0
            open_findings = session.scalar(select(func.count()).select_from(DriftFinding).where(
                DriftFinding.status == "open"
            )) or 0
            high_risk = session.scalar(select(func.count()).select_from(DriftFinding).where(
                DriftFinding.risk_level.in_(["high", "critical"])
            )) or 0
            permission_additions = session.scalars(select(DriftFinding.added_permissions).where(
                DriftFinding.status == "open"
            )).all()
            latest = session.scalar(select(DriftFinding.created_at).order_by(
                DriftFinding.created_at.desc()
            ).limit(1))
            total_findings = session.scalar(select(func.count()).select_from(DriftFinding)) or 0
            risk_distribution = {level: 0 for level in ("low", "medium", "high", "critical")}
            for level, count in session.execute(
                select(DriftFinding.risk_level, func.count()).group_by(DriftFinding.risk_level)
            ):
                if level in risk_distribution:
                    risk_distribution[level] = count
            recent_snapshots = session.execute(
                select(PolicySnapshot, Identity)
                .join(Identity, Identity.id == PolicySnapshot.identity_id)
                .order_by(PolicySnapshot.created_at.desc(), PolicySnapshot.id.desc())
                .limit(10)
            ).all()
            latest_collection = session.scalar(
                select(AWSCollectionRun).order_by(AWSCollectionRun.started_at.desc(), AWSCollectionRun.id.desc()).limit(1)
            )
            aws_collection_status = latest_collection.status if latest_collection else "pending"
            return {
                "identity_count": identity_count,
                "baselined_identity_count": baseline_count,
                "baseline_coverage_percent": round(baseline_count * 100 / identity_count, 1) if identity_count else 0,
                "total_findings": total_findings,
                "open_findings": open_findings,
                "pending_reviews": open_findings,
                "high_risk_findings": high_risk,
                "added_permission_count": sum(len(values or []) for values in permission_additions),
                "last_finding_at": iso_utc(latest) if latest else None,
                "risk_distribution": risk_distribution,
                "recent_identity_changes": [
                    {"snapshot_id": snapshot.id, "identity_id": identity.id, "identity_name": identity.name,
                     "provider": identity.provider, "label": snapshot.label,
                     "changed_at": iso_utc(snapshot.created_at), "grant_count": len(snapshot.grants or []),
                     "denial_count": len(snapshot.denials or [])}
                    for snapshot, identity in recent_snapshots
                ],
                "mode": "synthetic-local",
                "aws_collection": aws_collection_status,
            }

    @app.get("/api/aws/status")
    def aws_status():
        with sessions() as session:
            connection = session.get(AWSConnection, "aws-default")
            if not connection:
                return {
                    "status": "not_configured",
                    "region": os.getenv("AWS_REGION") or os.getenv("AWS_DEFAULT_REGION") or "us-east-1",
                    "credential_source": "provider-chain",
                    "account_id": None,
                    "last_successful_connection_at": None,
                    "last_collection_at": None,
                    "last_error": None,
                    "profile_name": None,
                    "secret_keys_stored": False,
                }
            return {
                "status": connection.status,
                "region": connection.region,
                "credential_source": connection.credential_source,
                "account_id": connection.account_id,
                "last_successful_connection_at": iso_utc(connection.last_successful_connection_at) if connection.last_successful_connection_at else None,
                "last_collection_at": iso_utc(connection.last_collection_at) if connection.last_collection_at else None,
                "last_error": connection.last_error,
                "profile_name": connection.profile_name,
                "secret_keys_stored": False,
            }

    @app.put("/api/aws/config")
    def aws_config(body: AWSConfigRequest):
        with sessions() as session:
            connection = session.get(AWSConnection, "aws-default")
            if not connection:
                connection = AWSConnection(
                    id="aws-default",
                    region=body.region,
                    profile_name=body.profile_name,
                    credential_source="aws-profile" if body.profile_name else "provider-chain",
                    status="not_tested",
                )
                session.add(connection)
            else:
                connection.region = body.region
                connection.profile_name = body.profile_name
                connection.credential_source = "aws-profile" if body.profile_name else "provider-chain"
                connection.status = "not_tested"
                connection.last_error = None
                connection.updated_at = utcnow()
            audit(session, "aws.connection.configure", {
                "region": body.region,
                "profile_configured": bool(body.profile_name),
                "secret_keys_stored": False,
            })
            session.commit()
            return aws_status()

    @app.post("/api/aws/test")
    def aws_test():
        with sessions() as session:
            connection = session.get(AWSConnection, "aws-default")
            region = connection.region if connection else os.getenv("AWS_REGION") or "us-east-1"
            profile_name = connection.profile_name if connection else None
            result = validate_connection(region=region, profile_name=profile_name)
            if not connection:
                connection = AWSConnection(
                    id="aws-default",
                    region=region,
                    profile_name=profile_name,
                    credential_source=result["credential_source"],
                    status=result["status"],
                )
                session.add(connection)
            connection.region = region
            connection.profile_name = profile_name
            connection.credential_source = result["credential_source"]
            connection.status = result["status"]
            connection.account_id = result.get("account_id")
            connection.last_error = result.get("error")
            if result["status"] == "connected":
                connection.last_successful_connection_at = utcnow()
            connection.updated_at = utcnow()
            audit(session, "aws.connection.test", {
                "status": result["status"],
                "region": region,
                "account_id": result.get("account_id"),
            })
            session.commit()
            return {key: value for key, value in result.items() if key != "arn"} | {
                "secret_keys_stored": False,
                "live_aws_test": result["status"] == "connected",
            }

    @app.get("/api/aws/roles")
    def aws_roles():
        with sessions() as session:
            connection = session.get(AWSConnection, "aws-default")
            region = connection.region if connection else os.getenv("AWS_REGION") or "us-east-1"
            profile_name = connection.profile_name if connection else None
            try:
                return AWSIAMCollector(region=region, profile_name=profile_name).list_roles()
            except AWSCollectionError as exc:
                raise HTTPException(502, str(exc)) from exc

    @app.post("/api/aws/collect")
    def aws_collect(body: AWSCollectionRequest):
        with sessions() as session:
            connection = session.get(AWSConnection, "aws-default")
            region = connection.region if connection else os.getenv("AWS_REGION") or "us-east-1"
            profile_name = connection.profile_name if connection else None
            run = AWSCollectionRun(
                id=identifier("awsrun"),
                region=region,
                source="aws-collected",
                status="running",
                identities_discovered=0,
                policies_collected=0,
                failure_count=0,
                errors=[],
                data={"role_name": body.role_name},
            )
            session.add(run)
            session.flush()
            try:
                result = AWSIAMCollector(region=region, profile_name=profile_name).collect(body.role_name)
                role_results = []
                for role in result["roles"]:
                    role_results.append(persist_role_collection(session, run.id, role, source="aws-collected"))
                run.account_id = result.get("account_id")
                run.identities_discovered = result["identities_discovered"]
                run.policies_collected = result["policies_collected"]
                run.failure_count = result["failure_count"]
                run.errors = result["errors"]
                run.status = "complete" if not result["failure_count"] else "partial"
                run.finished_at = utcnow()
                run.data = {
                    "role_name": body.role_name,
                    "role_results": role_results,
                    "policy_versions_collected": result["policy_versions_collected"],
                }
                if not connection:
                    connection = AWSConnection(
                        id="aws-default",
                        region=region,
                        profile_name=profile_name,
                        credential_source="aws-profile" if profile_name else "provider-chain",
                        status="connected",
                    )
                    session.add(connection)
                connection.status = "connected"
                connection.account_id = result.get("account_id")
                connection.last_successful_connection_at = utcnow()
                connection.last_collection_at = utcnow()
                connection.last_error = None
                connection.updated_at = utcnow()
            except Exception as exc:
                run.status = "failed"
                run.finished_at = utcnow()
                error = str(exc) if isinstance(exc, AWSCollectionError) else "AWS collection failed unexpectedly."
                run.errors = [{"error": error}]
                run.failure_count = 1
                if not connection:
                    connection = AWSConnection(
                        id="aws-default",
                        region=region,
                        profile_name=profile_name,
                        credential_source="aws-profile" if profile_name else "provider-chain",
                        status="error",
                    )
                    session.add(connection)
                connection.status = "error"
                connection.last_error = error
                connection.updated_at = utcnow()
            audit(session, "aws.collection.run", {
                "collection_id": run.id,
                "status": run.status,
                "source": "aws-collected",
                "identities_discovered": run.identities_discovered,
                "failure_count": run.failure_count,
            })
            session.commit()
            return {
                "id": run.id,
                "status": run.status,
                "source": run.source,
                "account_id": run.account_id,
                "region": run.region,
                "started_at": iso_utc(run.started_at),
                "finished_at": iso_utc(run.finished_at) if run.finished_at else None,
                "identities_discovered": run.identities_discovered,
                "policies_collected": run.policies_collected,
                "failure_count": run.failure_count,
                "errors": run.errors,
                "data": run.data,
            }

    @app.get("/api/aws/collections")
    def aws_collections(page: int = Query(1, ge=1), size: int = Query(50, ge=1, le=200)):
        with sessions() as session:
            query = select(AWSCollectionRun).order_by(AWSCollectionRun.started_at.desc(), AWSCollectionRun.id.desc())
            total, rows = paginate(session, query, page, size)
            return {
                "items": [{
                    "id": row.id,
                    "source": row.source,
                    "status": row.status,
                    "account_id": row.account_id,
                    "region": row.region,
                    "started_at": iso_utc(row.started_at),
                    "finished_at": iso_utc(row.finished_at) if row.finished_at else None,
                    "identities_discovered": row.identities_discovered,
                    "policies_collected": row.policies_collected,
                    "failure_count": row.failure_count,
                    "errors": row.errors,
                    "policy_versions_collected": row.data.get("policy_versions_collected", 0),
                } for row in rows],
                "total": total,
                "page": page,
                "size": size,
            }

    @app.get("/api/aws/collections/latest")
    def aws_latest_collection():
        with sessions() as session:
            row = session.scalar(select(AWSCollectionRun).where(
                AWSCollectionRun.status.in_(["complete", "success", "partial"])
            ).order_by(AWSCollectionRun.finished_at.desc()).limit(1))
            if not row:
                raise HTTPException(404, "No successful AWS collection is recorded")
            return {
                "id": row.id, "source": row.source, "status": row.status,
                "account_id": row.account_id, "region": row.region,
                "started_at": iso_utc(row.started_at),
                "finished_at": iso_utc(row.finished_at) if row.finished_at else None,
                "identities_discovered": row.identities_discovered,
                "policies_collected": row.policies_collected,
                "failure_count": row.failure_count,
                "errors": row.errors,
                "data": row.data,
            }

    @app.get("/api/aws/collections/{run_id}")
    def aws_collection_detail(run_id: str):
        with sessions() as session:
            row = session.get(AWSCollectionRun, run_id)
            if not row:
                raise HTTPException(404, "AWS collection run not found")
            return {
                "id": row.id, "source": row.source, "status": row.status,
                "account_id": row.account_id, "region": row.region,
                "started_at": iso_utc(row.started_at),
                "finished_at": iso_utc(row.finished_at) if row.finished_at else None,
                "identities_discovered": row.identities_discovered,
                "policies_collected": row.policies_collected,
                "failure_count": row.failure_count,
                "errors": row.errors,
                "data": row.data,
            }

    @app.get("/api/aws/collections/{run_id}/policy-versions")
    def aws_collection_policy_versions(run_id: str):
        with sessions() as session:
            if not session.get(AWSCollectionRun, run_id):
                raise HTTPException(404, "AWS collection run not found")
            rows = list(session.scalars(
                select(AWSManagedPolicyVersion)
                .where(AWSManagedPolicyVersion.collection_run_id == run_id)
                .order_by(
                    AWSManagedPolicyVersion.role_arn,
                    AWSManagedPolicyVersion.policy_arn,
                    AWSManagedPolicyVersion.version_id,
                )
            ))
            return {
                "items": [{
                    "id": row.id,
                    "role_arn": row.role_arn,
                    "policy_name": row.policy_name,
                    "policy_arn": row.policy_arn,
                    "version_id": row.version_id,
                    "is_default": row.is_default,
                    "create_date": iso_utc(row.create_date) if row.create_date else None,
                    "document": row.document,
                    "document_hash": row.document_hash,
                    "collected_at": iso_utc(row.collected_at),
                } for row in rows],
                "total": len(rows),
            }

    @app.get("/api/identities")
    def identities(q: str = Query("", max_length=150),
                   identity_type: Literal["user", "role", "workload", "service_account"] | None = None,
                   page: int = Query(1, ge=1), size: int = Query(50, ge=1, le=200)):
        with sessions() as session:
            query = select(Identity)
            if identity_type:
                query = query.where(Identity.identity_type == identity_type)
            if q:
                query = query.where(
                    Identity.name.contains(q, autoescape=True)
                    | Identity.arn.contains(q, autoescape=True)
                    | Identity.owner.contains(q, autoescape=True)
                )
            total, rows = paginate(session, query.order_by(Identity.name), page, size)
            return {"items": [identity_dict(session, row) for row in rows], "total": total,
                    "page": page, "size": size}

    @app.get("/api/identities/{item_id}")
    def identity_detail(item_id: str):
        with sessions() as session:
            identity = require_identity(session, item_id)
            value = identity_dict(session, identity, include_comparison=True)
            value["snapshots"] = [
                snapshot_dict(snapshot) for snapshot in session.scalars(
                    select(PolicySnapshot).where(PolicySnapshot.identity_id == item_id)
                    .order_by(PolicySnapshot.created_at.desc(), PolicySnapshot.id.desc())
                )
            ]
            return value

    @app.post("/api/identities/seed")
    def seed_identities():
        with sessions() as session:
            result = seed_synthetic_identities(session)
            audit(session, "iam.synthetic_seed", result)
            session.commit()
            return {**result, "mode": "synthetic-local", "external_calls": False}

    @app.post("/api/identities", status_code=201)
    def create_identity(body: IdentityCreate):
        with sessions() as session:
            identity_id = identifier("local")
            identity = Identity(
                id=identity_id, name=body.name, identity_type=body.identity_type,
                provider="local", account_id="local", arn=f"local://identity/{identity_id}",
                environment=body.environment, owner=body.owner,
                data={"description": "Operator-registered local identity", "source": "local registration"},
            )
            session.add(identity)
            audit(session, "iam.identity.register", {
                "identity_id": identity_id, "identity_type": body.identity_type,
                "provider": "local",
            })
            session.commit()
            return identity_dict(session, identity)

    @app.post("/api/identities/{item_id}/baseline")
    def capture_baseline(item_id: str, body: BaselineRequest):
        with sessions() as session:
            identity = require_identity(session, item_id)
            snapshot = session.scalar(
                select(PolicySnapshot).where(PolicySnapshot.identity_id == item_id)
                .order_by(PolicySnapshot.created_at.desc(), PolicySnapshot.id.desc()).limit(1)
            )
            if not snapshot:
                raise HTTPException(409, "Add a valid policy snapshot before capturing a baseline")
            baseline = PolicyBaseline(
                id=identifier("base"), identity_id=item_id, snapshot_id=snapshot.id,
                note=body.note.strip(),
            )
            session.add(baseline)
            audit(session, "iam.baseline.capture", {
                "identity_id": item_id, "baseline_id": baseline.id, "snapshot_id": snapshot.id,
            })
            session.commit()
            return {
                "identity": identity_dict(session, identity),
                "baseline": baseline_dict(session, baseline),
                "message": "Baseline captured from the latest validated policy snapshot.",
            }

    @app.post("/api/identities/{item_id}/snapshots")
    def add_policy_snapshot(item_id: str, body: PolicySnapshotRequest):
        with sessions() as session:
            require_identity(session, item_id)
            try:
                grants, denials, warnings = parse_policy(body.policy_document)
            except PolicyValidationError as exc:
                raise HTTPException(422, str(exc)) from exc
            canonical = json.dumps(body.policy_document, sort_keys=True, separators=(",", ":"), allow_nan=False)
            snapshot = PolicySnapshot(
                id=identifier("pol"), identity_id=item_id, label=body.label.strip(),
                policy_document=body.policy_document, grants=grants, denials=denials, warnings=warnings,
                document_hash=hashlib.sha256(canonical.encode("utf-8")).hexdigest(),
            )
            session.add(snapshot)
            session.flush()
            baseline = session.scalar(
                select(PolicyBaseline).where(PolicyBaseline.identity_id == item_id)
                .order_by(PolicyBaseline.created_at.desc(), PolicyBaseline.id.desc()).limit(1)
            )
            comparison = None
            finding_value = None
            if baseline:
                baseline_snapshot = session.get(PolicySnapshot, baseline.snapshot_id)
                comparison = compare_grants(
                    baseline_snapshot.grants, grants,
                    baseline_snapshot.denials or [], denials,
                )
                if any(comparison[key] for key in (
                    "added_permissions", "removed_permissions", "added_denials", "removed_denials",
                )):
                    finding = DriftFinding(
                        id=identifier("drift"), identity_id=item_id, baseline_id=baseline.id,
                        snapshot_id=snapshot.id, added_permissions=comparison["added_permissions"],
                        removed_permissions=comparison["removed_permissions"],
                        added_denials=comparison["added_denials"], removed_denials=comparison["removed_denials"],
                        risk_score=comparison["risk_score"], risk_level=comparison["risk_level"],
                        reasons=comparison["reasons"],
                    )
                    session.add(finding)
                    session.flush()
                    correlate_finding(session, finding, "permission")
                    finding_value = finding_dict(session, finding)
            audit(session, "iam.policy_snapshot", {
                "identity_id": item_id, "snapshot_id": snapshot.id,
                "added_permissions": len(comparison["added_permissions"]) if comparison else None,
                "removed_permissions": len(comparison["removed_permissions"]) if comparison else None,
                "added_denials": len(comparison["added_denials"]) if comparison else None,
                "removed_denials": len(comparison["removed_denials"]) if comparison else None,
            })
            session.commit()
            return {
                "snapshot": snapshot_dict(snapshot),
                "baseline_required": baseline is None,
                "comparison": comparison,
                "finding": finding_value,
                "message": (
                    "Snapshot saved. Capture a baseline before drift comparison."
                    if baseline is None else
                    "No permission changes from baseline."
                    if comparison and not any(comparison[key] for key in (
                        "added_permissions", "removed_permissions", "added_denials", "removed_denials",
                    )) else
                    "Snapshot compared with baseline."
                ),
            }

    @app.get("/api/demo/scenarios")
    def list_demo_scenarios():
        return {"items": demo_scenarios(), "synthetic": True}

    @app.post("/api/demo/scenarios/{scenario_id}/run")
    def execute_demo_scenario(scenario_id: str):
        with sessions() as session:
            result = run_demo_scenario(session, scenario_id)
            if result is None:
                raise HTTPException(404, "Demo scenario not found")
            audit(session, "iam.demo_scenario.run", {
                "scenario_id": scenario_id, "identity_id": result["identity"]["id"],
                "finding_id": result["finding"]["id"] if result["finding"] else None,
            })
            session.commit()
            return result

    @app.post("/api/demo/reset")
    def reset_demo(body: DemoResetRequest):
        with sessions() as session:
            result = reset_demo_scenarios(session)
            audit(session, "iam.demo_scenarios.reset", result)
            session.commit()
            return result

    def trust_finding_dict(session, finding):
        identity = session.get(Identity, finding.identity_id)
        correlations = list(session.scalars(select(FindingCloudTrailCorrelation).where(
            FindingCloudTrailCorrelation.trust_finding_id == finding.id
        ).order_by(FindingCloudTrailCorrelation.created_at.desc())))
        event_ids = [correlation.cloudtrail_event_id for correlation in correlations]
        events = list(session.scalars(select(CloudTrailEvent).where(
            CloudTrailEvent.id.in_(event_ids)
        ))) if event_ids else []
        event_by_id = {event.id: event for event in events}
        return {
            "id": finding.id,
            "identity_id": finding.identity_id,
            "identity_name": identity.name if identity else finding.identity_id,
            "identity_arn": identity.arn if identity else "",
            "baseline_id": finding.baseline_id,
            "snapshot_id": finding.snapshot_id,
            "created_at": iso_utc(finding.created_at),
            "updated_at": iso_utc(finding.updated_at),
            "status": finding.status,
            "drift_category": finding.drift_category,
            "previous_value": finding.previous_value,
            "current_value": finding.current_value,
            "added_principals": finding.added_principals,
            "removed_principals": finding.removed_principals,
            "triggered_rules": finding.triggered_rules,
            "risk_score": finding.risk_score,
            "risk_level": finding.risk_level,
            "explanation": finding.explanation,
            "potential_security_impact": finding.potential_security_impact,
            "recommended_remediation": finding.recommended_remediation,
            "source": finding.source,
            "related_cloudtrail": [
                {
                    "event_id": event_by_id[correlation.cloudtrail_event_id].id,
                    "event_name": event_by_id[correlation.cloudtrail_event_id].event_name,
                    "event_time": (
                        iso_utc(event_by_id[correlation.cloudtrail_event_id].event_time)
                        if event_by_id[correlation.cloudtrail_event_id].event_time
                        else None
                    ),
                    "actor_arn": event_by_id[correlation.cloudtrail_event_id].actor_arn,
                    "source_ip": event_by_id[correlation.cloudtrail_event_id].source_ip,
                    "match_type": correlation.match_type,
                    "confidence": correlation.confidence,
                    "explanation": correlation.explanation,
                    "validation_status": event_by_id[correlation.cloudtrail_event_id].validation_status,
                    "missing_fields": event_by_id[correlation.cloudtrail_event_id].missing_fields,
                    "warnings": event_by_id[correlation.cloudtrail_event_id].warnings,
                } for correlation in correlations if correlation.cloudtrail_event_id in event_by_id
            ],
        }

    @app.post("/api/trust/identities/{item_id}/snapshots")
    def add_trust_snapshot(item_id: str, body: TrustSnapshotRequest):
        with sessions() as session:
            identity = require_identity(session, item_id)
            try:
                normalized = normalize_trust_policy(body.trust_policy)
            except TrustPolicyError as exc:
                raise HTTPException(422, str(exc)) from exc
            snapshot = TrustPolicySnapshot(
                id=identifier("trust"),
                identity_id=item_id,
                source=body.source,
                trust_policy=body.trust_policy,
                normalized_principals=normalized["principals"],
                warnings=normalized["warnings"],
                document_hash=trust_document_hash(body.trust_policy),
            )
            session.add(snapshot)
            session.flush()
            baseline = session.scalar(
                select(TrustPolicyBaseline).where(TrustPolicyBaseline.identity_id == item_id)
                .order_by(TrustPolicyBaseline.created_at.desc(), TrustPolicyBaseline.id.desc()).limit(1)
            )
            comparison = None
            finding_value = None
            if baseline:
                previous = session.get(TrustPolicySnapshot, baseline.snapshot_id)
                comparison = compare_trust_policies(previous.trust_policy, body.trust_policy)
                if comparison["drift_category"] != "none":
                    finding = TrustDriftFinding(
                        id=identifier("t-drift"),
                        identity_id=item_id,
                        baseline_id=baseline.id,
                        snapshot_id=snapshot.id,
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
                        source=body.source,
                    )
                    session.add(finding)
                    session.flush()
                    correlate_finding(session, finding, "trust")
                    finding_value = trust_finding_dict(session, finding)
            audit(session, "iam.trust_snapshot", {
                "identity_id": item_id,
                "snapshot_id": snapshot.id,
                "source": body.source,
                "finding_id": finding_value["id"] if finding_value else None,
            })
            session.commit()
            return {
                "identity": {"id": identity.id, "name": identity.name, "arn": identity.arn},
                "snapshot": {
                    "id": snapshot.id,
                    "identity_id": snapshot.identity_id,
                    "created_at": iso_utc(snapshot.created_at),
                    "source": snapshot.source,
                    "trust_policy": snapshot.trust_policy,
                    "normalized_principals": snapshot.normalized_principals,
                    "warnings": snapshot.warnings,
                    "document_hash": snapshot.document_hash,
                },
                "baseline_required": baseline is None,
                "comparison": comparison,
                "finding": finding_value,
            }

    @app.post("/api/trust/identities/{item_id}/baseline")
    def capture_trust_baseline(item_id: str, body: TrustBaselineRequest):
        with sessions() as session:
            require_identity(session, item_id)
            snapshot = session.scalar(
                select(TrustPolicySnapshot).where(TrustPolicySnapshot.identity_id == item_id)
                .order_by(TrustPolicySnapshot.created_at.desc(), TrustPolicySnapshot.id.desc()).limit(1)
            )
            if not snapshot:
                raise HTTPException(409, "Add a valid trust-policy snapshot before capturing a baseline")
            baseline = TrustPolicyBaseline(
                id=identifier("tbase"),
                identity_id=item_id,
                snapshot_id=snapshot.id,
                note=body.note.strip(),
            )
            session.add(baseline)
            audit(session, "iam.trust_baseline.capture", {
                "identity_id": item_id,
                "baseline_id": baseline.id,
                "snapshot_id": snapshot.id,
            })
            session.commit()
            return {
                "baseline": {
                    "id": baseline.id,
                    "identity_id": baseline.identity_id,
                    "snapshot_id": baseline.snapshot_id,
                    "created_at": iso_utc(baseline.created_at),
                    "note": baseline.note,
                },
                "message": "Trust-policy baseline captured.",
            }

    @app.get("/api/trust/identities/{item_id}/comparison")
    def trust_comparison(item_id: str):
        with sessions() as session:
            identity = require_identity(session, item_id)
            baseline = session.scalar(
                select(TrustPolicyBaseline).where(TrustPolicyBaseline.identity_id == item_id)
                .order_by(TrustPolicyBaseline.created_at.desc(), TrustPolicyBaseline.id.desc()).limit(1)
            )
            current = session.scalar(
                select(TrustPolicySnapshot).where(TrustPolicySnapshot.identity_id == item_id)
                .order_by(TrustPolicySnapshot.created_at.desc(), TrustPolicySnapshot.id.desc()).limit(1)
            )
            previous = session.get(TrustPolicySnapshot, baseline.snapshot_id) if baseline else None
            previous_value = {
                "snapshot_id": previous.id,
                "trust_policy": previous.trust_policy,
                "source": previous.source,
                "warnings": previous.warnings,
            } if previous else None
            current_value = {
                "snapshot_id": current.id,
                "trust_policy": current.trust_policy,
                "source": current.source,
                "warnings": current.warnings,
            } if current else None
            if not baseline or not current:
                return {
                    "identity_id": item_id,
                    "identity_name": identity.name,
                    "baseline_required": True,
                    "previous": previous_value,
                    "current": current_value,
                    "comparison": None,
                }
            comparison = compare_trust_policies(previous.trust_policy, current.trust_policy)
            return {
                "identity_id": item_id,
                "identity_name": identity.name,
                "baseline_required": False,
                "previous": previous_value,
                "current": current_value,
                "comparison": comparison,
            }

    @app.get("/api/trust/findings")
    def trust_findings(
        identity_id: str | None = None,
        risk_level: Literal["low", "medium", "high", "critical"] | None = None,
        status: Literal["open", "reviewed", "accepted", "resolved", "dismissed"] | None = None,
        since: datetime | None = None,
        page: int = Query(1, ge=1),
        size: int = Query(50, ge=1, le=200),
    ):
        with sessions() as session:
            query = select(TrustDriftFinding)
            if identity_id:
                query = query.where(TrustDriftFinding.identity_id == identity_id)
            if risk_level:
                query = query.where(TrustDriftFinding.risk_level == risk_level)
            if status:
                query = query.where(TrustDriftFinding.status == status)
            if since:
                query = query.where(TrustDriftFinding.created_at >= since)
            total, rows = paginate(
                session,
                query.order_by(TrustDriftFinding.created_at.desc(), TrustDriftFinding.id.desc()),
                page,
                size,
            )
            return {
                "items": [trust_finding_dict(session, row) for row in rows],
                "total": total,
                "page": page,
                "size": size,
            }

    @app.get("/api/trust/findings/{finding_id}")
    def trust_finding_detail(finding_id: str):
        with sessions() as session:
            finding = session.get(TrustDriftFinding, finding_id)
            if not finding:
                raise HTTPException(404, "Trust drift finding not found")
            return trust_finding_dict(session, finding)

    @app.patch("/api/trust/findings/{finding_id}")
    def update_trust_finding(finding_id: str, body: TrustFindingPatch):
        with sessions() as session:
            finding = session.get(TrustDriftFinding, finding_id)
            if not finding:
                raise HTTPException(404, "Trust drift finding not found")
            previous = finding.status
            finding.status = body.status
            finding.updated_at = utcnow()
            audit(session, "iam.trust_finding.status", {
                "finding_id": finding_id,
                "identity_id": finding.identity_id,
                "previous": previous,
                "status": body.status,
            })
            session.commit()
            return trust_finding_dict(session, finding)

    @app.get("/api/findings")
    def iam_findings(status: Literal["open", "approved", "dismissed", "resolved"] | None = None,
                     identity_id: str | None = None,
                     page: int = Query(1, ge=1), size: int = Query(50, ge=1, le=200)):
        with sessions() as session:
            query = select(DriftFinding)
            if status:
                query = query.where(DriftFinding.status == status)
            if identity_id:
                query = query.where(DriftFinding.identity_id == identity_id)
            total, rows = paginate(
                session, query.order_by(DriftFinding.created_at.desc(), DriftFinding.id.desc()), page, size
            )
            return {"items": [finding_dict(session, row) for row in rows], "total": total,
                    "page": page, "size": size}

    @app.get("/api/findings/export")
    def export_iam_findings(format: Literal["json", "csv"] = Query("json")):
        with sessions() as session:
            rows = list(session.scalars(select(DriftFinding).order_by(
                DriftFinding.created_at.desc(), DriftFinding.id.desc()
            )))
            values = [finding_dict(session, row) for row in rows]
            audit(session, "iam.findings.export", {"format": format, "count": len(values)})
            session.commit()
            if format == "json":
                return JSONResponse(values, headers={"Content-Disposition": 'attachment; filename="iam-findings.json"'})
            output = io.StringIO(newline="")
            writer = csv.DictWriter(output, fieldnames=[
                "id", "identity_id", "identity_name", "status", "risk_score", "risk_level",
                "created_at", "added_permissions", "removed_permissions",
                "added_denials", "removed_denials", "triggered_rules",
                "potential_security_impact", "recommended_remediation", "reasons",
            ])
            writer.writeheader()
            for value in values:
                row = {
                    **value,
                    "added_permissions": json.dumps(value["added_permissions"]),
                    "removed_permissions": json.dumps(value["removed_permissions"]),
                    "added_denials": json.dumps(value["added_denials"]),
                    "removed_denials": json.dumps(value["removed_denials"]),
                    "triggered_rules": json.dumps(value["triggered_rules"]),
                    "reasons": json.dumps(value["reasons"]),
                }
                writer.writerow({
                    key: _spreadsheet_safe_csv_value(row.get(key, ""))
                    for key in writer.fieldnames
                })
            return Response(
                output.getvalue(), media_type="text/csv",
                headers={"Content-Disposition": 'attachment; filename="iam-findings.csv"'},
            )

    @app.get("/api/findings/{item_id}")
    def iam_finding_detail(item_id: str):
        with sessions() as session:
            return finding_dict(session, require_finding(session, item_id))

    @app.patch("/api/findings/{item_id}")
    def update_iam_finding(item_id: str, body: DriftFindingPatch):
        with sessions() as session:
            finding = require_finding(session, item_id)
            previous = finding.status
            finding.status = body.status
            finding.updated_at = utcnow()
            audit(session, "iam.finding.status", {
                "finding_id": item_id, "identity_id": finding.identity_id,
                "previous": previous, "status": body.status,
            })
            session.commit()
            return finding_dict(session, finding)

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

    @app.post("/api/cloudtrail/upload")
    async def upload_cloudtrail(file: UploadFile = File(...)):
        content = await file.read(MAX_BODY + 1)
        if len(content) > MAX_BODY:
            raise HTTPException(413, "CloudTrail file exceeds 5 MiB")
        try:
            records = parse_cloudtrail_json(content)
        except ValueError as exc:
            raise HTTPException(422, str(exc)) from exc
        accepted = []
        duplicates = []
        errors = []
        with sessions() as session:
            for index, record in enumerate(records, 1):
                try:
                    extracted = extract_cloudtrail_event(record, index)
                    event, created = persist_cloudtrail_event(session, extracted)
                    if created:
                        accepted.append(event.id)
                    else:
                        duplicates.append(event.id)
                except ValueError as exc:
                    errors.append({"record": index, "error": str(exc)})
            audit(session, "cloudtrail.upload", {
                "filename": file.filename or "cloudtrail.json",
                "accepted": len(accepted),
                "duplicates": len(duplicates),
                "invalid": len(errors),
                "source": "cloudtrail-upload",
            })
            session.commit()
        return {
            "accepted": len(accepted),
            "duplicates": len(duplicates),
            "invalid": len(errors),
            "errors": errors[:100],
            "source": "CLOUDTRAIL-UPLOAD",
            "events": accepted,
        }

    @app.get("/api/cloudtrail/events")
    def cloudtrail_events(
        event_name: str | None = Query(None, max_length=200),
        identity: str | None = Query(None, max_length=500),
        account_id: str | None = Query(None, max_length=32),
        page: int = Query(1, ge=1),
        size: int = Query(50, ge=1, le=200),
    ):
        with sessions() as session:
            query = select(CloudTrailEvent)
            if event_name:
                query = query.where(CloudTrailEvent.event_name == event_name)
            if account_id:
                query = query.where(CloudTrailEvent.aws_account_id == account_id)
            if identity:
                query = query.where(
                    CloudTrailEvent.actor_arn.contains(identity, autoescape=True)
                    | CloudTrailEvent.target_resource.contains(identity, autoescape=True)
                )
            total, rows = paginate(
                session,
                query.order_by(CloudTrailEvent.event_time.desc(), CloudTrailEvent.id.desc()),
                page,
                size,
            )
            return {
                "items": [{
                    "id": row.id,
                    "event_id": row.event_id,
                    "event_name": row.event_name,
                    "event_time": iso_utc(row.event_time) if row.event_time else None,
                    "actor_arn": row.actor_arn,
                    "actor_type": row.actor_type,
                    "aws_account_id": row.aws_account_id,
                    "target_resource": row.target_resource,
                    "source_ip": row.source_ip,
                    "request_parameters": row.request_parameters,
                    "policy_information": row.policy_information,
                    "source": "CLOUDTRAIL-UPLOAD",
                    "imported_at": iso_utc(row.imported_at),
                    "validation_status": row.validation_status,
                    "missing_fields": row.missing_fields,
                    "warnings": row.warnings,
                } for row in rows],
                "total": total,
                "page": page,
                "size": size,
            }

    @app.get("/api/cloudtrail/events/{event_id}")
    def cloudtrail_event_detail(event_id: str):
        with sessions() as session:
            event = session.get(CloudTrailEvent, event_id)
            if not event:
                raise HTTPException(404, "CloudTrail event not found")
            correlations = list(session.scalars(select(FindingCloudTrailCorrelation).where(
                FindingCloudTrailCorrelation.cloudtrail_event_id == event_id
            )))
            return {
                "id": event.id,
                "event_id": event.event_id,
                "event_name": event.event_name,
                "event_time": iso_utc(event.event_time) if event.event_time else None,
                "actor_arn": event.actor_arn,
                "actor_type": event.actor_type,
                "aws_account_id": event.aws_account_id,
                "target_resource": event.target_resource,
                "source_ip": event.source_ip,
                "request_parameters": event.request_parameters,
                "policy_information": event.policy_information,
                "raw_event": event.raw_event,
                "source": "CLOUDTRAIL-UPLOAD",
                "imported_at": iso_utc(event.imported_at),
                "validation_status": event.validation_status,
                "missing_fields": event.missing_fields,
                "warnings": event.warnings,
                "correlations": [{
                    "finding_id": correlation.finding_id,
                    "trust_finding_id": correlation.trust_finding_id,
                    "match_type": correlation.match_type,
                    "confidence": correlation.confidence,
                    "explanation": correlation.explanation,
                } for correlation in correlations],
            }

    @app.get("/api/cloudtrail/findings/{finding_id}/correlations")
    def cloudtrail_finding_correlations(finding_id: str, finding_type: Literal["permission", "trust"] = "permission"):
        with sessions() as session:
            if finding_type == "trust":
                query = select(FindingCloudTrailCorrelation).where(
                    FindingCloudTrailCorrelation.trust_finding_id == finding_id
                )
            else:
                query = select(FindingCloudTrailCorrelation).where(
                    FindingCloudTrailCorrelation.finding_id == finding_id
                )
            correlations = list(session.scalars(query))
            event_ids = [correlation.cloudtrail_event_id for correlation in correlations]
            events = list(session.scalars(select(CloudTrailEvent).where(
                CloudTrailEvent.id.in_(event_ids)
            ))) if event_ids else []
            event_by_id = {event.id: event for event in events}
            return {
                "finding_id": finding_id,
                "finding_type": finding_type,
                "correlations": [{
                    "event": {
                        "id": event_by_id[correlation.cloudtrail_event_id].id,
                        "event_name": event_by_id[correlation.cloudtrail_event_id].event_name,
                        "event_time": (
                            iso_utc(event_by_id[correlation.cloudtrail_event_id].event_time)
                            if event_by_id[correlation.cloudtrail_event_id].event_time
                            else None
                        ),
                        "target_resource": event_by_id[correlation.cloudtrail_event_id].target_resource,
                        "actor_arn": event_by_id[correlation.cloudtrail_event_id].actor_arn,
                        "source_ip": event_by_id[correlation.cloudtrail_event_id].source_ip,
                        "source": "CLOUDTRAIL-UPLOAD",
                        "validation_status": event_by_id[correlation.cloudtrail_event_id].validation_status,
                        "missing_fields": event_by_id[correlation.cloudtrail_event_id].missing_fields,
                        "warnings": event_by_id[correlation.cloudtrail_event_id].warnings,
                    },
                    "match_type": correlation.match_type,
                    "confidence": correlation.confidence,
                    "explanation": correlation.explanation,
                } for correlation in correlations if correlation.cloudtrail_event_id in event_by_id],
            }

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
