"""Write audit events: one database row, then one syslog message.

The database row is the record of truth. If it cannot be written the caller's
action must fail, so database errors propagate. A syslog failure is logged
(without the event detail) and does not undo the row.

Callers must never pass secrets in any field. Secret masking (Phase 1) will be
applied here as a second line of defence once it exists.
"""

from __future__ import annotations

import logging
from datetime import UTC, datetime
from typing import Any

from sqlalchemy.orm import sessionmaker

from app.audit.models import AuditEvent
from app.audit.syslog import SEV_NOTICE, SEV_WARNING, SyslogMessage, SyslogSender

log = logging.getLogger(__name__)

# Results that are logged at syslog severity "warning" rather than "notice".
WARNING_RESULTS = frozenset({"failure", "denied", "error"})


class AuditLog:
    def __init__(self, session_factory: sessionmaker[Any], sender: SyslogSender | None) -> None:
        self._session_factory = session_factory
        self._sender = sender

    def record(
        self,
        event: str,
        *,
        result: str,
        actor_id: int | None = None,
        actor_name: str | None = None,
        source_ip: str | None = None,
        device: str | None = None,
        change_id: int | None = None,
        detail: str | None = None,
    ) -> AuditEvent:
        row = AuditEvent(
            ts_utc=datetime.now(UTC).replace(tzinfo=None),
            actor_id=actor_id,
            actor_name=actor_name,
            source_ip=source_ip,
            event=event,
            device=device,
            change_id=change_id,
            result=result,
            detail=detail,
        )
        with self._session_factory() as session:
            session.add(row)
            session.commit()

        if self._sender is not None:
            self._send(self._sender, row)
        return row

    @staticmethod
    def _send(sender: SyslogSender, row: AuditEvent) -> None:
        summary = f"{row.event} {row.result}"
        if row.actor_name:
            summary += f" by {row.actor_name}"
        if row.device:
            summary += f" on {row.device}"
        msg = SyslogMessage(
            severity=SEV_WARNING if row.result in WARNING_RESULTS else SEV_NOTICE,
            msgid=row.event,
            timestamp=row.ts_utc.replace(tzinfo=UTC),
            params={
                "id": str(row.id),
                "event": row.event,
                "result": row.result,
                "actor_id": None if row.actor_id is None else str(row.actor_id),
                "actor": row.actor_name,
                "src": row.source_ip,
                "device": row.device,
                "change_id": None if row.change_id is None else str(row.change_id),
                "detail": row.detail,
            },
            text=summary,
        )
        try:
            sender.send(msg)
        except OSError as exc:
            log.warning(
                "syslog send failed for audit event id=%s event=%s: %s",
                row.id,
                row.event,
                exc.__class__.__name__,
            )
