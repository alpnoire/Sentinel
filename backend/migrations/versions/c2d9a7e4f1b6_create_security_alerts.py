"""create security alerts table

Revision ID: c2d9a7e4f1b6
Revises: 8acb796340e3
Create Date: 2026-12-01
"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = "c2d9a7e4f1b6"
down_revision: Union[str, Sequence[str], None] = "8acb796340e3"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "security_alerts",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("rule_id", sa.String(length=100), nullable=False),
        sa.Column("title", sa.String(length=200), nullable=False),
        sa.Column("severity", sa.String(length=20), nullable=False),
        sa.Column("status", sa.String(length=20), nullable=False),
        sa.Column("description", sa.Text(), nullable=False),
        sa.Column("source_ip", sa.String(length=45), nullable=True),
        sa.Column("event_id", sa.Integer(), nullable=False),
        sa.Column("evidence", sa.JSON(), nullable=False),
        sa.Column("occurrence_count", sa.Integer(), nullable=False),
        sa.Column("first_seen_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_seen_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["event_id"], ["security_events.id"], ondelete="CASCADE"
        ),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_security_alerts_id", "security_alerts", ["id"])
    op.create_index("ix_security_alerts_rule_id", "security_alerts", ["rule_id"])
    op.create_index("ix_security_alerts_severity", "security_alerts", ["severity"])
    op.create_index("ix_security_alerts_status", "security_alerts", ["status"])
    op.create_index("ix_security_alerts_source_ip", "security_alerts", ["source_ip"])
    op.create_index("ix_security_alerts_event_id", "security_alerts", ["event_id"])
    op.create_index(
        "ix_security_alerts_last_seen_at", "security_alerts", ["last_seen_at"]
    )
    op.create_index(
        "ix_security_alerts_rule_source_status",
        "security_alerts",
        ["rule_id", "source_ip", "status"],
    )


def downgrade() -> None:
    op.drop_index("ix_security_alerts_rule_source_status", table_name="security_alerts")
    op.drop_index("ix_security_alerts_last_seen_at", table_name="security_alerts")
    op.drop_index("ix_security_alerts_event_id", table_name="security_alerts")
    op.drop_index("ix_security_alerts_source_ip", table_name="security_alerts")
    op.drop_index("ix_security_alerts_status", table_name="security_alerts")
    op.drop_index("ix_security_alerts_severity", table_name="security_alerts")
    op.drop_index("ix_security_alerts_rule_id", table_name="security_alerts")
    op.drop_index("ix_security_alerts_id", table_name="security_alerts")
    op.drop_table("security_alerts")
