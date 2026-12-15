import os
from datetime import datetime, timezone
from pathlib import Path

from sqlalchemy import JSON, DateTime, Float, ForeignKey, String, UniqueConstraint, create_engine, event
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, sessionmaker

ROOT = Path(__file__).resolve().parents[2]
DATA_DIR = ROOT / "runtime"
DATA_DIR.mkdir(exist_ok=True)


def utcnow():
    return datetime.now(timezone.utc)


def iso_utc(value):
    aware = value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value
    return aware.astimezone(timezone.utc).isoformat()


class Base(DeclarativeBase):
    pass


class Event(Base):
    __tablename__ = "events"
    event_id: Mapped[str] = mapped_column(String(100), primary_key=True)
    timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)
    source_type: Mapped[str] = mapped_column(String(20), index=True)
    host_id: Mapped[str | None] = mapped_column(String(200), index=True)
    data: Mapped[dict] = mapped_column(JSON)


class Detection(Base):
    __tablename__ = "detections"
    id: Mapped[str] = mapped_column(String(60), primary_key=True)
    event_id: Mapped[str] = mapped_column(ForeignKey("events.event_id"), index=True)
    incident_id: Mapped[str] = mapped_column(ForeignKey("incidents.id"), index=True)
    detector: Mapped[str] = mapped_column(String(100))
    score: Mapped[float] = mapped_column(Float)
    data: Mapped[dict] = mapped_column(JSON)


class Incident(Base):
    __tablename__ = "incidents"
    id: Mapped[str] = mapped_column(String(60), primary_key=True)
    title: Mapped[str] = mapped_column(String(300))
    entity: Mapped[str] = mapped_column(String(300), index=True)
    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)
    status: Mapped[str] = mapped_column(String(30), default="open")
    assignee: Mapped[str] = mapped_column(String(100), default="")
    severity: Mapped[str] = mapped_column(String(20))
    risk: Mapped[float] = mapped_column(Float)
    data: Mapped[dict] = mapped_column(JSON)


class AuditLog(Base):
    __tablename__ = "audit_logs"
    id: Mapped[str] = mapped_column(String(60), primary_key=True)
    timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    action: Mapped[str] = mapped_column(String(80))
    actor: Mapped[str] = mapped_column(String(100), default="local-analyst")
    data: Mapped[dict] = mapped_column(JSON)


class ResponseAction(Base):
    __tablename__ = "response_actions"
    id: Mapped[str] = mapped_column(String(60), primary_key=True)
    incident_id: Mapped[str] = mapped_column(ForeignKey("incidents.id"))
    timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    data: Mapped[dict] = mapped_column(JSON)


class Setting(Base):
    __tablename__ = "settings"
    key: Mapped[str] = mapped_column(String(80), primary_key=True)
    data: Mapped[dict] = mapped_column(JSON)


class Identity(Base):
    __tablename__ = "iam_identities"
    id: Mapped[str] = mapped_column(String(100), primary_key=True)
    name: Mapped[str] = mapped_column(String(200), nullable=False, index=True)
    identity_type: Mapped[str] = mapped_column(String(40), nullable=False, index=True)
    provider: Mapped[str] = mapped_column(String(40), nullable=False, default="synthetic")
    account_id: Mapped[str] = mapped_column(String(32), nullable=False, default="local")
    arn: Mapped[str] = mapped_column(String(500), nullable=False, default="")
    environment: Mapped[str] = mapped_column(String(80), nullable=False, default="local")
    owner: Mapped[str] = mapped_column(String(120), nullable=False, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    data: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)


class PolicySnapshot(Base):
    __tablename__ = "iam_policy_snapshots"
    id: Mapped[str] = mapped_column(String(60), primary_key=True)
    identity_id: Mapped[str] = mapped_column(ForeignKey("iam_identities.id"), index=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True, nullable=False)
    label: Mapped[str] = mapped_column(String(160), nullable=False, default="Policy snapshot")
    policy_document: Mapped[dict] = mapped_column(JSON, nullable=False)
    grants: Mapped[list] = mapped_column(JSON, nullable=False)
    denials: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    warnings: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    document_hash: Mapped[str] = mapped_column(String(64), nullable=False)


class PolicyBaseline(Base):
    __tablename__ = "iam_policy_baselines"
    id: Mapped[str] = mapped_column(String(60), primary_key=True)
    identity_id: Mapped[str] = mapped_column(ForeignKey("iam_identities.id"), index=True, nullable=False)
    snapshot_id: Mapped[str] = mapped_column(ForeignKey("iam_policy_snapshots.id"), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True, nullable=False)
    note: Mapped[str] = mapped_column(String(500), nullable=False, default="")


class DriftFinding(Base):
    __tablename__ = "iam_drift_findings"
    __table_args__ = (
        UniqueConstraint("identity_id", "baseline_id", "snapshot_id", name="uq_iam_finding_snapshot"),
    )
    id: Mapped[str] = mapped_column(String(60), primary_key=True)
    identity_id: Mapped[str] = mapped_column(ForeignKey("iam_identities.id"), index=True, nullable=False)
    baseline_id: Mapped[str] = mapped_column(ForeignKey("iam_policy_baselines.id"), nullable=False)
    snapshot_id: Mapped[str] = mapped_column(ForeignKey("iam_policy_snapshots.id"), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="open", index=True)
    added_permissions: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    removed_permissions: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    added_denials: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    removed_denials: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    risk_score: Mapped[float] = mapped_column(Float, nullable=False, default=0)
    risk_level: Mapped[str] = mapped_column(String(20), nullable=False, default="low")
    reasons: Mapped[list] = mapped_column(JSON, nullable=False, default=list)


class AWSConnection(Base):
    __tablename__ = "aws_connections"
    id: Mapped[str] = mapped_column(String(60), primary_key=True)
    region: Mapped[str] = mapped_column(String(80), nullable=False, default="us-east-1")
    profile_name: Mapped[str | None] = mapped_column(String(200), nullable=True)
    credential_source: Mapped[str] = mapped_column(String(80), nullable=False, default="provider-chain")
    account_id: Mapped[str | None] = mapped_column(String(32), nullable=True)
    status: Mapped[str] = mapped_column(String(30), nullable=False, default="not_configured")
    last_successful_connection_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_collection_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_error: Mapped[str | None] = mapped_column(String(2000), nullable=True)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class AWSCollectionRun(Base):
    __tablename__ = "aws_collection_runs"
    id: Mapped[str] = mapped_column(String(60), primary_key=True)
    account_id: Mapped[str | None] = mapped_column(String(32), nullable=True)
    region: Mapped[str] = mapped_column(String(80), nullable=False)
    source: Mapped[str] = mapped_column(String(30), nullable=False)
    status: Mapped[str] = mapped_column(String(30), nullable=False, index=True)
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True, nullable=False)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    identities_discovered: Mapped[int] = mapped_column(nullable=False, default=0)
    policies_collected: Mapped[int] = mapped_column(nullable=False, default=0)
    failure_count: Mapped[int] = mapped_column(nullable=False, default=0)
    errors: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    data: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)


class AWSManagedPolicyVersion(Base):
    __tablename__ = "aws_managed_policy_versions"
    __table_args__ = (
        UniqueConstraint(
            "collection_run_id",
            "policy_arn",
            "version_id",
            name="uq_aws_policy_version",
        ),
    )
    id: Mapped[str] = mapped_column(String(60), primary_key=True)
    collection_run_id: Mapped[str] = mapped_column(
        ForeignKey("aws_collection_runs.id"), index=True, nullable=False
    )
    account_id: Mapped[str | None] = mapped_column(String(32), nullable=True)
    region: Mapped[str] = mapped_column(String(80), nullable=False)
    role_arn: Mapped[str] = mapped_column(String(500), nullable=False)
    policy_name: Mapped[str] = mapped_column(String(200), nullable=False)
    policy_arn: Mapped[str] = mapped_column(String(500), nullable=False)
    version_id: Mapped[str] = mapped_column(String(40), nullable=False)
    is_default: Mapped[bool] = mapped_column(nullable=False, default=False)
    create_date: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    document: Mapped[dict] = mapped_column(JSON, nullable=False)
    document_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    collected_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class TrustPolicySnapshot(Base):
    __tablename__ = "iam_trust_policy_snapshots"
    id: Mapped[str] = mapped_column(String(60), primary_key=True)
    identity_id: Mapped[str] = mapped_column(ForeignKey("iam_identities.id"), index=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True, nullable=False)
    source: Mapped[str] = mapped_column(String(30), nullable=False, default="synthetic")
    collection_run_id: Mapped[str | None] = mapped_column(ForeignKey("aws_collection_runs.id"), nullable=True)
    trust_policy: Mapped[dict] = mapped_column(JSON, nullable=False)
    normalized_principals: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    warnings: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    document_hash: Mapped[str] = mapped_column(String(64), nullable=False)


class TrustPolicyBaseline(Base):
    __tablename__ = "iam_trust_policy_baselines"
    id: Mapped[str] = mapped_column(String(60), primary_key=True)
    identity_id: Mapped[str] = mapped_column(ForeignKey("iam_identities.id"), index=True, nullable=False)
    snapshot_id: Mapped[str] = mapped_column(ForeignKey("iam_trust_policy_snapshots.id"), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    note: Mapped[str] = mapped_column(String(500), nullable=False, default="")


class TrustDriftFinding(Base):
    __tablename__ = "iam_trust_drift_findings"
    id: Mapped[str] = mapped_column(String(60), primary_key=True)
    identity_id: Mapped[str] = mapped_column(ForeignKey("iam_identities.id"), index=True, nullable=False)
    baseline_id: Mapped[str] = mapped_column(ForeignKey("iam_trust_policy_baselines.id"), nullable=False)
    snapshot_id: Mapped[str] = mapped_column(ForeignKey("iam_trust_policy_snapshots.id"), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="open", index=True)
    drift_category: Mapped[str] = mapped_column(String(60), nullable=False)
    previous_value: Mapped[dict] = mapped_column(JSON, nullable=False)
    current_value: Mapped[dict] = mapped_column(JSON, nullable=False)
    added_principals: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    removed_principals: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    triggered_rules: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    risk_score: Mapped[float] = mapped_column(Float, nullable=False, default=0)
    risk_level: Mapped[str] = mapped_column(String(20), nullable=False, index=True)
    explanation: Mapped[str] = mapped_column(String(4000), nullable=False, default="")
    potential_security_impact: Mapped[str] = mapped_column(String(4000), nullable=False, default="")
    recommended_remediation: Mapped[str] = mapped_column(String(4000), nullable=False, default="")
    source: Mapped[str] = mapped_column(String(30), nullable=False, default="synthetic")


class CloudTrailEvent(Base):
    __tablename__ = "cloudtrail_events"
    id: Mapped[str] = mapped_column(String(100), primary_key=True)
    event_id: Mapped[str | None] = mapped_column(String(100), nullable=True, index=True)
    event_name: Mapped[str] = mapped_column(String(200), nullable=False, index=True)
    event_time: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), index=True, nullable=True)
    actor_arn: Mapped[str | None] = mapped_column(String(500), nullable=True)
    actor_type: Mapped[str | None] = mapped_column(String(100), nullable=True)
    aws_account_id: Mapped[str | None] = mapped_column(String(32), nullable=True, index=True)
    target_resource: Mapped[str | None] = mapped_column(String(500), nullable=True)
    source_ip: Mapped[str | None] = mapped_column(String(100), nullable=True)
    request_parameters: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    policy_information: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    raw_event: Mapped[dict] = mapped_column(JSON, nullable=False)
    source: Mapped[str] = mapped_column(String(30), nullable=False, default="cloudtrail-upload")
    imported_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    validation_status: Mapped[str] = mapped_column(String(20), nullable=False, default="complete")
    missing_fields: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    warnings: Mapped[list] = mapped_column(JSON, nullable=False, default=list)


class FindingCloudTrailCorrelation(Base):
    __tablename__ = "iam_finding_cloudtrail_correlations"
    __table_args__ = (
        UniqueConstraint("finding_id", "cloudtrail_event_id", name="uq_iam_finding_cloudtrail_event"),
    )
    id: Mapped[str] = mapped_column(String(60), primary_key=True)
    finding_id: Mapped[str | None] = mapped_column(ForeignKey("iam_drift_findings.id"), index=True, nullable=True)
    trust_finding_id: Mapped[str | None] = mapped_column(ForeignKey("iam_trust_drift_findings.id"), index=True, nullable=True)
    cloudtrail_event_id: Mapped[str] = mapped_column(ForeignKey("cloudtrail_events.id"), index=True, nullable=False)
    match_type: Mapped[str] = mapped_column(String(100), nullable=False)
    confidence: Mapped[str] = mapped_column(String(20), nullable=False)
    explanation: Mapped[str] = mapped_column(String(2000), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


def database(url=None):
    engine = create_engine(
        url or os.getenv("AEGIS_DATABASE_URL", f"sqlite:///{DATA_DIR / 'aegiscloud.db'}"),
        connect_args={"check_same_thread": False},
    )

    @event.listens_for(engine, "connect")
    def configure(connection, _):
        connection.execute("PRAGMA foreign_keys=ON")
        connection.execute("PRAGMA busy_timeout=10000")

    return engine, sessionmaker(engine, expire_on_commit=False)
