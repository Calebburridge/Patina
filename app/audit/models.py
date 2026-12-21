"""The append-only audit_event table.

Append-only is enforced twice: the ORM refuses updates and deletes, and SQLite
triggers (created by the initial migration) abort any UPDATE or DELETE issued
directly in SQL.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any

from sqlalchemy import DateTime, Integer, String, Text, event
from sqlalchemy.orm import Mapped, mapped_column

from app.db import Base


class AuditImmutableError(Exception):
    """Raised on any attempt to change or remove an audit record."""


class AuditEvent(Base):
    __tablename__ = "audit_event"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    ts_utc: Mapped[datetime] = mapped_column(DateTime(timezone=False), nullable=False, index=True)
    actor_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    actor_name: Mapped[str | None] = mapped_column(String(255), nullable=True)
    source_ip: Mapped[str | None] = mapped_column(String(45), nullable=True)
    event: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    device: Mapped[str | None] = mapped_column(String(255), nullable=True, index=True)
    change_id: Mapped[int | None] = mapped_column(Integer, nullable=True, index=True)
    result: Mapped[str] = mapped_column(String(32), nullable=False)
    detail: Mapped[str | None] = mapped_column(Text, nullable=True)


@event.listens_for(AuditEvent, "before_update")
def _refuse_update(*_args: Any) -> None:
    raise AuditImmutableError("audit_event rows cannot be updated")


@event.listens_for(AuditEvent, "before_delete")
def _refuse_delete(*_args: Any) -> None:
    raise AuditImmutableError("audit_event rows cannot be deleted")
