"""Add local IAM identity, policy baseline and drift finding tables.

Existing telemetry/SOC tables are intentionally left untouched.
"""
from alembic import op
import sqlalchemy as sa


revision = "0002"
down_revision = "0001"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "iam_identities",
        sa.Column("id", sa.String(100), primary_key=True),
        sa.Column("name", sa.String(200), nullable=False),
        sa.Column("identity_type", sa.String(40), nullable=False),
        sa.Column("provider", sa.String(40), nullable=False),
        sa.Column("account_id", sa.String(32), nullable=False),
        sa.Column("arn", sa.String(500), nullable=False),
        sa.Column("environment", sa.String(80), nullable=False),
        sa.Column("owner", sa.String(120), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("data", sa.JSON(), nullable=False),
    )
    op.create_index("ix_iam_identities_name", "iam_identities", ["name"])
    op.create_index("ix_iam_identities_identity_type", "iam_identities", ["identity_type"])

    op.create_table(
        "iam_policy_snapshots",
        sa.Column("id", sa.String(60), primary_key=True),
        sa.Column("identity_id", sa.String(100), sa.ForeignKey("iam_identities.id"), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("label", sa.String(160), nullable=False),
        sa.Column("policy_document", sa.JSON(), nullable=False),
        sa.Column("grants", sa.JSON(), nullable=False),
        sa.Column("warnings", sa.JSON(), nullable=False),
        sa.Column("document_hash", sa.String(64), nullable=False),
    )
    op.create_index("ix_iam_policy_snapshots_identity_id", "iam_policy_snapshots", ["identity_id"])
    op.create_index("ix_iam_policy_snapshots_created_at", "iam_policy_snapshots", ["created_at"])

    op.create_table(
        "iam_policy_baselines",
        sa.Column("id", sa.String(60), primary_key=True),
        sa.Column("identity_id", sa.String(100), sa.ForeignKey("iam_identities.id"), nullable=False),
        sa.Column("snapshot_id", sa.String(60), sa.ForeignKey("iam_policy_snapshots.id"), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("note", sa.String(500), nullable=False),
    )
    op.create_index("ix_iam_policy_baselines_identity_id", "iam_policy_baselines", ["identity_id"])
    op.create_index("ix_iam_policy_baselines_created_at", "iam_policy_baselines", ["created_at"])

    op.create_table(
        "iam_drift_findings",
        sa.Column("id", sa.String(60), primary_key=True),
        sa.Column("identity_id", sa.String(100), sa.ForeignKey("iam_identities.id"), nullable=False),
        sa.Column("baseline_id", sa.String(60), sa.ForeignKey("iam_policy_baselines.id"), nullable=False),
        sa.Column("snapshot_id", sa.String(60), sa.ForeignKey("iam_policy_snapshots.id"), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("status", sa.String(24), nullable=False),
        sa.Column("added_permissions", sa.JSON(), nullable=False),
        sa.Column("removed_permissions", sa.JSON(), nullable=False),
        sa.Column("risk_score", sa.Float(), nullable=False),
        sa.Column("risk_level", sa.String(20), nullable=False),
        sa.Column("reasons", sa.JSON(), nullable=False),
        sa.UniqueConstraint("identity_id", "baseline_id", "snapshot_id", name="uq_iam_finding_snapshot"),
    )
    op.create_index("ix_iam_drift_findings_identity_id", "iam_drift_findings", ["identity_id"])
    op.create_index("ix_iam_drift_findings_created_at", "iam_drift_findings", ["created_at"])
    op.create_index("ix_iam_drift_findings_status", "iam_drift_findings", ["status"])


def downgrade():
    op.drop_index("ix_iam_drift_findings_status", table_name="iam_drift_findings")
    op.drop_index("ix_iam_drift_findings_created_at", table_name="iam_drift_findings")
    op.drop_index("ix_iam_drift_findings_identity_id", table_name="iam_drift_findings")
    op.drop_table("iam_drift_findings")
    op.drop_index("ix_iam_policy_baselines_created_at", table_name="iam_policy_baselines")
    op.drop_index("ix_iam_policy_baselines_identity_id", table_name="iam_policy_baselines")
    op.drop_table("iam_policy_baselines")
    op.drop_index("ix_iam_policy_snapshots_created_at", table_name="iam_policy_snapshots")
    op.drop_index("ix_iam_policy_snapshots_identity_id", table_name="iam_policy_snapshots")
    op.drop_table("iam_policy_snapshots")
    op.drop_index("ix_iam_identities_identity_type", table_name="iam_identities")
    op.drop_index("ix_iam_identities_name", table_name="iam_identities")
    op.drop_table("iam_identities")
