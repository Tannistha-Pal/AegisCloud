"""Persist normalized policy conditions and explicit Deny deltas."""
from alembic import op
import sqlalchemy as sa


revision = "0003"
down_revision = "0002"
branch_labels = None
depends_on = None


def upgrade():
    empty_json_array = sa.text("'[]'")
    op.add_column(
        "iam_policy_snapshots",
        sa.Column("denials", sa.JSON(), nullable=False, server_default=empty_json_array),
    )
    op.add_column(
        "iam_drift_findings",
        sa.Column("added_denials", sa.JSON(), nullable=False, server_default=empty_json_array),
    )
    op.add_column(
        "iam_drift_findings",
        sa.Column("removed_denials", sa.JSON(), nullable=False, server_default=empty_json_array),
    )


def downgrade():
    op.drop_column("iam_drift_findings", "removed_denials")
    op.drop_column("iam_drift_findings", "added_denials")
    op.drop_column("iam_policy_snapshots", "denials")
