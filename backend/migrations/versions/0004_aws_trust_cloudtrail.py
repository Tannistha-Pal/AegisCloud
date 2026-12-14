"""Add AWS collection, trust drift and CloudTrail investigation tables."""
from alembic import op
import sqlalchemy as sa


revision = "0004"
down_revision = "0003"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "aws_connections",
        sa.Column("id", sa.String(60), primary_key=True),
        sa.Column("region", sa.String(80), nullable=False),
        sa.Column("profile_name", sa.String(200), nullable=True),
        sa.Column("credential_source", sa.String(80), nullable=False),
        sa.Column("account_id", sa.String(32), nullable=True),
        sa.Column("status", sa.String(30), nullable=False),
        sa.Column("last_successful_connection_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_collection_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_error", sa.String(2000), nullable=True),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_table(
        "aws_collection_runs",
        sa.Column("id", sa.String(60), primary_key=True),
        sa.Column("account_id", sa.String(32), nullable=True),
        sa.Column("region", sa.String(80), nullable=False),
        sa.Column("source", sa.String(30), nullable=False),
        sa.Column("status", sa.String(30), nullable=False),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("finished_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("identities_discovered", sa.Integer(), nullable=False),
        sa.Column("policies_collected", sa.Integer(), nullable=False),
        sa.Column("failure_count", sa.Integer(), nullable=False),
        sa.Column("errors", sa.JSON(), nullable=False),
        sa.Column("data", sa.JSON(), nullable=False),
    )
    op.create_index("ix_aws_collection_runs_status", "aws_collection_runs", ["status"])
    op.create_index("ix_aws_collection_runs_started_at", "aws_collection_runs", ["started_at"])

    op.create_table(
        "iam_trust_policy_snapshots",
        sa.Column("id", sa.String(60), primary_key=True),
        sa.Column("identity_id", sa.String(100), sa.ForeignKey("iam_identities.id"), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("source", sa.String(30), nullable=False),
        sa.Column("collection_run_id", sa.String(60), sa.ForeignKey("aws_collection_runs.id"), nullable=True),
        sa.Column("trust_policy", sa.JSON(), nullable=False),
        sa.Column("normalized_principals", sa.JSON(), nullable=False),
        sa.Column("warnings", sa.JSON(), nullable=False),
        sa.Column("document_hash", sa.String(64), nullable=False),
    )
    op.create_index("ix_iam_trust_policy_snapshots_identity_id", "iam_trust_policy_snapshots", ["identity_id"])
    op.create_index("ix_iam_trust_policy_snapshots_created_at", "iam_trust_policy_snapshots", ["created_at"])

    op.create_table(
        "iam_trust_policy_baselines",
        sa.Column("id", sa.String(60), primary_key=True),
        sa.Column("identity_id", sa.String(100), sa.ForeignKey("iam_identities.id"), nullable=False),
        sa.Column("snapshot_id", sa.String(60), sa.ForeignKey("iam_trust_policy_snapshots.id"), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("note", sa.String(500), nullable=False),
    )
    op.create_index("ix_iam_trust_policy_baselines_identity_id", "iam_trust_policy_baselines", ["identity_id"])

    op.create_table(
        "iam_trust_drift_findings",
        sa.Column("id", sa.String(60), primary_key=True),
        sa.Column("identity_id", sa.String(100), sa.ForeignKey("iam_identities.id"), nullable=False),
        sa.Column("baseline_id", sa.String(60), sa.ForeignKey("iam_trust_policy_baselines.id"), nullable=False),
        sa.Column("snapshot_id", sa.String(60), sa.ForeignKey("iam_trust_policy_snapshots.id"), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("status", sa.String(24), nullable=False),
        sa.Column("drift_category", sa.String(60), nullable=False),
        sa.Column("previous_value", sa.JSON(), nullable=False),
        sa.Column("current_value", sa.JSON(), nullable=False),
        sa.Column("added_principals", sa.JSON(), nullable=False),
        sa.Column("removed_principals", sa.JSON(), nullable=False),
        sa.Column("triggered_rules", sa.JSON(), nullable=False),
        sa.Column("risk_score", sa.Float(), nullable=False),
        sa.Column("risk_level", sa.String(20), nullable=False),
        sa.Column("explanation", sa.String(4000), nullable=False),
        sa.Column("potential_security_impact", sa.String(4000), nullable=False),
        sa.Column("recommended_remediation", sa.String(4000), nullable=False),
        sa.Column("source", sa.String(30), nullable=False),
    )
    op.create_index("ix_iam_trust_drift_findings_identity_id", "iam_trust_drift_findings", ["identity_id"])
    op.create_index("ix_iam_trust_drift_findings_created_at", "iam_trust_drift_findings", ["created_at"])
    op.create_index("ix_iam_trust_drift_findings_status", "iam_trust_drift_findings", ["status"])
    op.create_index("ix_iam_trust_drift_findings_risk_level", "iam_trust_drift_findings", ["risk_level"])

    op.create_table(
        "cloudtrail_events",
        sa.Column("id", sa.String(100), primary_key=True),
        sa.Column("event_id", sa.String(100), nullable=True),
        sa.Column("event_name", sa.String(200), nullable=False),
        sa.Column("event_time", sa.DateTime(timezone=True), nullable=False),
        sa.Column("actor_arn", sa.String(500), nullable=True),
        sa.Column("actor_type", sa.String(100), nullable=True),
        sa.Column("aws_account_id", sa.String(32), nullable=True),
        sa.Column("target_resource", sa.String(500), nullable=True),
        sa.Column("source_ip", sa.String(100), nullable=True),
        sa.Column("request_parameters", sa.JSON(), nullable=False),
        sa.Column("policy_information", sa.JSON(), nullable=False),
        sa.Column("raw_event", sa.JSON(), nullable=False),
        sa.Column("source", sa.String(30), nullable=False),
        sa.Column("imported_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_cloudtrail_events_event_id", "cloudtrail_events", ["event_id"])
    op.create_index("ix_cloudtrail_events_event_name", "cloudtrail_events", ["event_name"])
    op.create_index("ix_cloudtrail_events_event_time", "cloudtrail_events", ["event_time"])
    op.create_index("ix_cloudtrail_events_aws_account_id", "cloudtrail_events", ["aws_account_id"])

    op.create_table(
        "iam_finding_cloudtrail_correlations",
        sa.Column("id", sa.String(60), primary_key=True),
        sa.Column("finding_id", sa.String(60), sa.ForeignKey("iam_drift_findings.id"), nullable=True),
        sa.Column("trust_finding_id", sa.String(60), sa.ForeignKey("iam_trust_drift_findings.id"), nullable=True),
        sa.Column("cloudtrail_event_id", sa.String(100), sa.ForeignKey("cloudtrail_events.id"), nullable=False),
        sa.Column("match_type", sa.String(100), nullable=False),
        sa.Column("confidence", sa.String(20), nullable=False),
        sa.Column("explanation", sa.String(2000), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("finding_id", "cloudtrail_event_id", name="uq_iam_finding_cloudtrail_event"),
    )


def downgrade():
    op.drop_table("iam_finding_cloudtrail_correlations")
    op.drop_index("ix_cloudtrail_events_aws_account_id", table_name="cloudtrail_events")
    op.drop_index("ix_cloudtrail_events_event_time", table_name="cloudtrail_events")
    op.drop_index("ix_cloudtrail_events_event_name", table_name="cloudtrail_events")
    op.drop_index("ix_cloudtrail_events_event_id", table_name="cloudtrail_events")
    op.drop_table("cloudtrail_events")
    op.drop_index("ix_iam_trust_drift_findings_risk_level", table_name="iam_trust_drift_findings")
    op.drop_index("ix_iam_trust_drift_findings_status", table_name="iam_trust_drift_findings")
    op.drop_index("ix_iam_trust_drift_findings_created_at", table_name="iam_trust_drift_findings")
    op.drop_index("ix_iam_trust_drift_findings_identity_id", table_name="iam_trust_drift_findings")
    op.drop_table("iam_trust_drift_findings")
    op.drop_index("ix_iam_trust_policy_baselines_identity_id", table_name="iam_trust_policy_baselines")
    op.drop_table("iam_trust_policy_baselines")
    op.drop_index("ix_iam_trust_policy_snapshots_created_at", table_name="iam_trust_policy_snapshots")
    op.drop_index("ix_iam_trust_policy_snapshots_identity_id", table_name="iam_trust_policy_snapshots")
    op.drop_table("iam_trust_policy_snapshots")
    op.drop_index("ix_aws_collection_runs_started_at", table_name="aws_collection_runs")
    op.drop_index("ix_aws_collection_runs_status", table_name="aws_collection_runs")
    op.drop_table("aws_collection_runs")
    op.drop_table("aws_connections")
