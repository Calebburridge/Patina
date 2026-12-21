"""audit_event table, append-only

Revision ID: 0001
Revises:
Create Date: 2026-12-21
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0001"
down_revision: str | None = None
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "audit_event",
        sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column("ts_utc", sa.DateTime(), nullable=False),
        sa.Column("actor_id", sa.Integer(), nullable=True),
        sa.Column("actor_name", sa.String(255), nullable=True),
        sa.Column("source_ip", sa.String(45), nullable=True),
        sa.Column("event", sa.String(64), nullable=False),
        sa.Column("device", sa.String(255), nullable=True),
        sa.Column("change_id", sa.Integer(), nullable=True),
        sa.Column("result", sa.String(32), nullable=False),
        sa.Column("detail", sa.Text(), nullable=True),
    )
    op.create_index("ix_audit_event_ts_utc", "audit_event", ["ts_utc"])
    op.create_index("ix_audit_event_event", "audit_event", ["event"])
    op.create_index("ix_audit_event_device", "audit_event", ["device"])
    op.create_index("ix_audit_event_change_id", "audit_event", ["change_id"])
    # Inserts only. These triggers stop UPDATE and DELETE even from raw SQL.
    op.execute(
        "CREATE TRIGGER audit_event_no_update BEFORE UPDATE ON audit_event "
        "BEGIN SELECT RAISE(ABORT, 'audit_event is append-only'); END"
    )
    op.execute(
        "CREATE TRIGGER audit_event_no_delete BEFORE DELETE ON audit_event "
        "BEGIN SELECT RAISE(ABORT, 'audit_event is append-only'); END"
    )


def downgrade() -> None:
    # Dropping the audit trail is deliberately not supported.
    raise RuntimeError("audit_event cannot be downgraded")
