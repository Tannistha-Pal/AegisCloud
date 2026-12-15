"""Preserve incomplete CloudTrail evidence and strengthen correlation metadata."""

from alembic import op
import sqlalchemy as sa


revision = "0006"
down_revision = "0005"
branch_labels = None
depends_on = None


def upgrade():
    op.execute(
        """
        DELETE FROM iam_finding_cloudtrail_correlations
        WHERE trust_finding_id IS NOT NULL
          AND id NOT IN (
            SELECT MIN(id)
            FROM iam_finding_cloudtrail_correlations
            WHERE trust_finding_id IS NOT NULL
            GROUP BY trust_finding_id, cloudtrail_event_id
          )
        """
    )
    with op.batch_alter_table("cloudtrail_events") as batch:
        batch.alter_column(
            "event_time",
            existing_type=sa.DateTime(timezone=True),
            nullable=True,
        )
        batch.add_column(
            sa.Column("validation_status", sa.String(20), nullable=False, server_default="complete")
        )
        batch.add_column(
            sa.Column("missing_fields", sa.JSON(), nullable=False, server_default="[]")
        )
        batch.add_column(
            sa.Column("warnings", sa.JSON(), nullable=False, server_default="[]")
        )

    with op.batch_alter_table("iam_finding_cloudtrail_correlations") as batch:
        batch.create_index(
            "ix_iam_trust_finding_cloudtrail_event",
            ["trust_finding_id", "cloudtrail_event_id"],
            unique=True,
        )


def downgrade():
    with op.batch_alter_table("iam_finding_cloudtrail_correlations") as batch:
        batch.drop_index("ix_iam_trust_finding_cloudtrail_event")
    with op.batch_alter_table("cloudtrail_events") as batch:
        batch.drop_column("warnings")
        batch.drop_column("missing_fields")
        batch.drop_column("validation_status")
        batch.alter_column(
            "event_time",
            existing_type=sa.DateTime(timezone=True),
            nullable=False,
        )
