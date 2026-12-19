"""Phase 10-12 tables: users, api_keys, canary_tokens, honey_accounts, allowlist_entries, alert_feedback, app_settings.

Revision ID: 0002
Revises: 0001
"""
from alembic import op
import sqlalchemy as sa

revision = "0002"
down_revision = "0001"
branch_labels = None
depends_on = None

TZ = sa.DateTime(timezone=True)


def _missing(name: str) -> bool:
    return not sa.inspect(op.get_bind()).has_table(name)


def upgrade() -> None:
    if _missing("users"):
        op.create_table("users",
            sa.Column("id", sa.String(40), primary_key=True),
            sa.Column("username", sa.String(80), nullable=False),
            sa.Column("password_hash", sa.String(300), nullable=False),
            sa.Column("role", sa.String(16), nullable=False),
            sa.Column("disabled", sa.Boolean, nullable=False),
            sa.Column("created_at", TZ, nullable=False))
        op.create_index("ix_users_username", "users", ["username"], unique=True)
    if _missing("api_keys"):
        op.create_table("api_keys",
            sa.Column("id", sa.String(40), primary_key=True),
            sa.Column("name", sa.String(120), nullable=False),
            sa.Column("key_prefix", sa.String(16), nullable=False),
            sa.Column("key_hash", sa.String(64), nullable=False),
            sa.Column("scope", sa.String(24), nullable=False),
            sa.Column("host_id", sa.String(32), sa.ForeignKey("nodes.id"), nullable=True),
            sa.Column("revoked", sa.Boolean, nullable=False),
            sa.Column("created_at", TZ, nullable=False),
            sa.Column("last_used_at", TZ, nullable=True),
            sa.Column("meta", sa.JSON, nullable=False))
        op.create_index("ix_api_keys_key_hash", "api_keys", ["key_hash"], unique=True)
    if _missing("canary_tokens"):
        op.create_table("canary_tokens",
            sa.Column("id", sa.String(40), primary_key=True),
            sa.Column("token", sa.String(64), nullable=False),
            sa.Column("kind", sa.String(16), nullable=False),
            sa.Column("label", sa.String(160), nullable=False),
            sa.Column("host_id", sa.String(32), sa.ForeignKey("nodes.id"), nullable=True),
            sa.Column("decoy_id", sa.String(40), nullable=True),
            sa.Column("active", sa.Boolean, nullable=False),
            sa.Column("trigger_count", sa.Integer, nullable=False),
            sa.Column("created_at", TZ, nullable=False),
            sa.Column("last_triggered_at", TZ, nullable=True))
        op.create_index("ix_canary_tokens_token", "canary_tokens", ["token"], unique=True)
    if _missing("honey_accounts"):
        op.create_table("honey_accounts",
            sa.Column("id", sa.String(40), primary_key=True),
            sa.Column("username", sa.String(120), nullable=False),
            sa.Column("service", sa.String(24), nullable=False),
            sa.Column("host_id", sa.String(32), sa.ForeignKey("nodes.id"), nullable=True),
            sa.Column("note", sa.String(240), nullable=False),
            sa.Column("active", sa.Boolean, nullable=False),
            sa.Column("trigger_count", sa.Integer, nullable=False),
            sa.Column("created_at", TZ, nullable=False))
        op.create_index("ix_honey_accounts_username", "honey_accounts", ["username"])
    if _missing("allowlist_entries"):
        op.create_table("allowlist_entries",
            sa.Column("id", sa.String(40), primary_key=True),
            sa.Column("kind", sa.String(16), nullable=False),
            sa.Column("value", sa.String(240), nullable=False),
            sa.Column("note", sa.String(240), nullable=False),
            sa.Column("created_by", sa.String(80), nullable=False),
            sa.Column("active", sa.Boolean, nullable=False),
            sa.Column("created_at", TZ, nullable=False),
            sa.Column("expires_at", TZ, nullable=True))
    if _missing("alert_feedback"):
        op.create_table("alert_feedback",
            sa.Column("id", sa.String(40), primary_key=True),
            sa.Column("alert_id", sa.String(40), sa.ForeignKey("alerts.id"), nullable=False),
            sa.Column("verdict", sa.String(24), nullable=False),
            sa.Column("note", sa.String(500), nullable=False),
            sa.Column("created_by", sa.String(80), nullable=False),
            sa.Column("created_at", TZ, nullable=False),
            sa.Column("factors", sa.JSON, nullable=False))
        op.create_index("ix_alert_feedback_alert_id", "alert_feedback", ["alert_id"], unique=True)
    if _missing("app_settings"):
        op.create_table("app_settings",
            sa.Column("key", sa.String(64), primary_key=True),
            sa.Column("value", sa.JSON, nullable=False),
            sa.Column("updated_at", TZ, nullable=False),
            sa.Column("updated_by", sa.String(80), nullable=False))


def downgrade() -> None:
    for table in ("app_settings", "alert_feedback", "allowlist_entries", "honey_accounts",
                  "canary_tokens", "api_keys", "users"):
        op.drop_table(table)
