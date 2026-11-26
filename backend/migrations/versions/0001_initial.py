"""Initial local telemetry schema."""
from alembic import op
import sqlalchemy as sa

revision = "0001"
down_revision = None
branch_labels = None
depends_on = None


def upgrade():
    op.create_table("events",
        sa.Column("event_id", sa.String(100), primary_key=True),
        sa.Column("timestamp", sa.DateTime(timezone=True), nullable=False),
        sa.Column("source_type", sa.String(20), nullable=False),
        sa.Column("host_id", sa.String(200), nullable=True),
        sa.Column("data", sa.JSON(), nullable=False))
    for col in ("timestamp", "source_type", "host_id"):
        op.create_index(f"ix_events_{col}", "events", [col])
    op.create_table("incidents",
        sa.Column("id", sa.String(60), primary_key=True),
        sa.Column("title", sa.String(300), nullable=False),
        sa.Column("entity", sa.String(300), nullable=False),
        sa.Column("first_seen", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_seen", sa.DateTime(timezone=True), nullable=False),
        sa.Column("status", sa.String(30), nullable=False),
        sa.Column("assignee", sa.String(100), nullable=False),
        sa.Column("severity", sa.String(20), nullable=False),
        sa.Column("risk", sa.Float(), nullable=False),
        sa.Column("data", sa.JSON(), nullable=False))
    for col in ("entity", "last_seen"):
        op.create_index(f"ix_incidents_{col}", "incidents", [col])
    op.create_table("detections",
        sa.Column("id", sa.String(60), primary_key=True),
        sa.Column("event_id", sa.String(100), sa.ForeignKey("events.event_id"), nullable=False),
        sa.Column("incident_id", sa.String(60), sa.ForeignKey("incidents.id"), nullable=False),
        sa.Column("detector", sa.String(100), nullable=False),
        sa.Column("score", sa.Float(), nullable=False),
        sa.Column("data", sa.JSON(), nullable=False))
    for col in ("event_id", "incident_id"):
        op.create_index(f"ix_detections_{col}", "detections", [col])
    op.create_table("audit_logs",
        sa.Column("id", sa.String(60), primary_key=True),
        sa.Column("timestamp", sa.DateTime(timezone=True), nullable=False),
        sa.Column("action", sa.String(80), nullable=False),
        sa.Column("actor", sa.String(100), nullable=False),
        sa.Column("data", sa.JSON(), nullable=False))
    op.create_table("response_actions",
        sa.Column("id", sa.String(60), primary_key=True),
        sa.Column("incident_id", sa.String(60), sa.ForeignKey("incidents.id"), nullable=False),
        sa.Column("timestamp", sa.DateTime(timezone=True), nullable=False),
        sa.Column("data", sa.JSON(), nullable=False))
    op.create_table("settings",
        sa.Column("key", sa.String(80), primary_key=True),
        sa.Column("data", sa.JSON(), nullable=False))


def downgrade():
    for table in ("settings", "response_actions", "audit_logs", "detections", "incidents", "events"):
        op.drop_table(table)
