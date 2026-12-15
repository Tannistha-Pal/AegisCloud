"""Persist historical AWS managed policy versions."""

from alembic import op
import sqlalchemy as sa


revision = "0005"
down_revision = "0004"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "aws_managed_policy_versions",
        sa.Column("id", sa.String(60), primary_key=True),
        sa.Column(
            "collection_run_id",
            sa.String(60),
            sa.ForeignKey("aws_collection_runs.id"),
            nullable=False,
        ),
        sa.Column("account_id", sa.String(32), nullable=True),
        sa.Column("region", sa.String(80), nullable=False),
        sa.Column("role_arn", sa.String(500), nullable=False),
        sa.Column("policy_name", sa.String(200), nullable=False),
        sa.Column("policy_arn", sa.String(500), nullable=False),
        sa.Column("version_id", sa.String(40), nullable=False),
        sa.Column("is_default", sa.Boolean(), nullable=False),
        sa.Column("create_date", sa.DateTime(timezone=True), nullable=True),
        sa.Column("document", sa.JSON(), nullable=False),
        sa.Column("document_hash", sa.String(64), nullable=False),
        sa.Column("collected_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint(
            "collection_run_id",
            "policy_arn",
            "version_id",
            name="uq_aws_policy_version",
        ),
    )
    op.create_index(
        "ix_aws_managed_policy_versions_collection_run_id",
        "aws_managed_policy_versions",
        ["collection_run_id"],
    )
    op.create_index(
        "ix_aws_managed_policy_versions_role_arn",
        "aws_managed_policy_versions",
        ["role_arn"],
    )
    op.create_index(
        "ix_aws_managed_policy_versions_policy_arn",
        "aws_managed_policy_versions",
        ["policy_arn"],
    )


def downgrade():
    op.drop_index(
        "ix_aws_managed_policy_versions_policy_arn",
        table_name="aws_managed_policy_versions",
    )
    op.drop_index(
        "ix_aws_managed_policy_versions_role_arn",
        table_name="aws_managed_policy_versions",
    )
    op.drop_index(
        "ix_aws_managed_policy_versions_collection_run_id",
        table_name="aws_managed_policy_versions",
    )
    op.drop_table("aws_managed_policy_versions")
