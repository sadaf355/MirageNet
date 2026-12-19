"""Baseline: the original six simulator tables.

Idempotent on purpose: databases created earlier by ``Base.metadata.create_all`` already contain these
tables, so each one is only created when missing. That lets existing deployments adopt Alembic with a
plain ``alembic upgrade head``.

Revision ID: 0001
Revises:
"""
from alembic import op
import sqlalchemy as sa

revision = "0001"
down_revision = None
branch_labels = None
depends_on = None

TZ = sa.DateTime(timezone=True)


def _missing(name: str) -> bool:
    return not sa.inspect(op.get_bind()).has_table(name)


def upgrade() -> None:
    if _missing("nodes"):
        op.create_table("nodes",
            sa.Column("id", sa.String(32), primary_key=True),
            sa.Column("hostname", sa.String(32), nullable=False),
            sa.Column("role", sa.String(80), nullable=False),
            sa.Column("zone", sa.String(32), nullable=False),
            sa.Column("status", sa.String(24), nullable=False),
            sa.Column("data_value", sa.Float, nullable=False),
            sa.Column("description", sa.Text, nullable=False))
        op.create_index("ix_nodes_hostname", "nodes", ["hostname"], unique=True)
    if _missing("decoys"):
        op.create_table("decoys",
            sa.Column("id", sa.String(40), primary_key=True),
            sa.Column("name", sa.String(160), nullable=False),
            sa.Column("decoy_type", sa.String(48), nullable=False),
            sa.Column("host_id", sa.String(32), sa.ForeignKey("nodes.id"), nullable=False),
            sa.Column("token", sa.String(80), nullable=False),
            sa.Column("quality_score", sa.Float, nullable=False),
            sa.Column("enticement_score", sa.Float, nullable=False),
            sa.Column("status", sa.String(24), nullable=False),
            sa.Column("content", sa.JSON, nullable=False))
        op.create_index("ix_decoys_host_id", "decoys", ["host_id"])
        op.create_index("ix_decoys_token", "decoys", ["token"], unique=True)
    if _missing("events"):
        op.create_table("events",
            sa.Column("id", sa.String(40), primary_key=True),
            sa.Column("event_type", sa.String(64), nullable=False),
            sa.Column("host_id", sa.String(32), sa.ForeignKey("nodes.id"), nullable=True),
            sa.Column("actor_id", sa.String(80), nullable=False),
            sa.Column("timestamp", TZ, nullable=False),
            sa.Column("evidence", sa.JSON, nullable=False))
        op.create_index("ix_events_event_type", "events", ["event_type"])
        op.create_index("ix_events_host_id", "events", ["host_id"])
        op.create_index("ix_events_timestamp", "events", ["timestamp"])
    if _missing("sessions"):
        op.create_table("sessions",
            sa.Column("id", sa.String(40), primary_key=True),
            sa.Column("actor_id", sa.String(80), nullable=False),
            sa.Column("started_at", TZ, nullable=False),
            sa.Column("last_seen_at", TZ, nullable=False),
            sa.Column("confidence", sa.Float, nullable=False),
            sa.Column("status", sa.String(24), nullable=False))
        op.create_index("ix_sessions_actor_id", "sessions", ["actor_id"])
    if _missing("alerts"):
        op.create_table("alerts",
            sa.Column("id", sa.String(40), primary_key=True),
            sa.Column("title", sa.String(180), nullable=False),
            sa.Column("severity", sa.String(16), nullable=False),
            sa.Column("confidence", sa.Float, nullable=False),
            sa.Column("host_id", sa.String(32), sa.ForeignKey("nodes.id"), nullable=True),
            sa.Column("status", sa.String(24), nullable=False),
            sa.Column("timestamp", TZ, nullable=False),
            sa.Column("evidence", sa.JSON, nullable=False))
        op.create_index("ix_alerts_severity", "alerts", ["severity"])
        op.create_index("ix_alerts_timestamp", "alerts", ["timestamp"])
    if _missing("incidents"):
        op.create_table("incidents",
            sa.Column("id", sa.String(40), primary_key=True),
            sa.Column("title", sa.String(180), nullable=False),
            sa.Column("status", sa.String(24), nullable=False),
            sa.Column("severity", sa.String(16), nullable=False),
            sa.Column("started_at", TZ, nullable=False),
            sa.Column("summary", sa.Text, nullable=False),
            sa.Column("evidence", sa.JSON, nullable=False))


def downgrade() -> None:
    for table in ("incidents", "alerts", "sessions", "events", "decoys", "nodes"):
        op.drop_table(table)
