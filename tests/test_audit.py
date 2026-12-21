"""audit_event is append-only, and every record also goes to syslog."""

from __future__ import annotations

import logging
import socket

import pytest
from alembic import command
from sqlalchemy import delete, select, text, update
from sqlalchemy.exc import IntegrityError

from app.audit import AuditEvent, AuditImmutableError, AuditLog, SyslogSender
from app.db import make_engine, make_session_factory
from app.migrate import alembic_config
from app.settings import AppConfig


@pytest.fixture
def factory(migrated_config: AppConfig):  # type: ignore[no-untyped-def]
    engine = make_engine(migrated_config.db_path)
    yield make_session_factory(engine)
    engine.dispose()


@pytest.fixture
def udp_listener():  # type: ignore[no-untyped-def]
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("127.0.0.1", 0))
    sock.settimeout(2)
    yield sock
    sock.close()


def _record(log: AuditLog) -> AuditEvent:
    return log.record(
        "sign_in",
        result="success",
        actor_id=7,
        actor_name="alice",
        source_ip="192.0.2.10",
        device="sw-lab-1",
        change_id=42,
        detail="local login",
    )


def test_record_inserts_row_and_sends_syslog(factory, udp_listener) -> None:  # type: ignore[no-untyped-def]
    port = udp_listener.getsockname()[1]
    log = AuditLog(factory, SyslogSender("127.0.0.1", port, "udp"))
    row = _record(log)

    with factory() as s:
        stored = s.scalars(select(AuditEvent)).one()
    assert stored.id == row.id
    assert (stored.event, stored.result, stored.actor_id, stored.actor_name) == (
        "sign_in",
        "success",
        7,
        "alice",
    )
    assert (stored.source_ip, stored.device, stored.change_id) == ("192.0.2.10", "sw-lab-1", 42)
    assert stored.ts_utc is not None

    data, _ = udp_listener.recvfrom(4096)
    line = data.decode()
    assert line.startswith("<133>1 ")  # local0.notice
    for part in (
        'event="sign_in"',
        'result="success"',
        'actor="alice"',
        'src="192.0.2.10"',
        'device="sw-lab-1"',
        'change_id="42"',
        f'id="{row.id}"',
    ):
        assert part in line


def test_failure_results_are_syslog_warnings(factory, udp_listener) -> None:  # type: ignore[no-untyped-def]
    log = AuditLog(factory, SyslogSender("127.0.0.1", udp_listener.getsockname()[1], "udp"))
    log.record("sign_in_failed", result="failure", actor_name="mallory")
    data, _ = udp_listener.recvfrom(4096)
    assert data.startswith(b"<132>1 ")  # local0.warning


def test_orm_update_refused(factory) -> None:  # type: ignore[no-untyped-def]
    _record(AuditLog(factory, None))
    with factory() as s:
        row = s.scalars(select(AuditEvent)).one()
        row.result = "tampered"
        with pytest.raises(AuditImmutableError):
            s.commit()


def test_orm_delete_refused(factory) -> None:  # type: ignore[no-untyped-def]
    _record(AuditLog(factory, None))
    with factory() as s:
        s.delete(s.scalars(select(AuditEvent)).one())
        with pytest.raises(AuditImmutableError):
            s.commit()


@pytest.mark.parametrize(
    "stmt",
    [
        text("UPDATE audit_event SET result = 'tampered'"),
        text("DELETE FROM audit_event"),
        update(AuditEvent).values(result="tampered"),
        delete(AuditEvent),
    ],
    ids=["raw-update", "raw-delete", "bulk-update", "bulk-delete"],
)
def test_sql_update_and_delete_refused_by_triggers(factory, stmt) -> None:  # type: ignore[no-untyped-def]
    _record(AuditLog(factory, None))
    with factory() as s:
        with pytest.raises(IntegrityError, match="append-only"):
            s.execute(stmt)
        s.rollback()
        assert s.scalars(select(AuditEvent)).one().result == "success"


def test_syslog_failure_keeps_row_and_logs_no_detail(
    factory,
    caplog: pytest.LogCaptureFixture,  # type: ignore[no-untyped-def]
) -> None:
    class Broken(SyslogSender):
        def send(self, msg):  # type: ignore[no-untyped-def]
            raise ConnectionRefusedError("nope")

    log = AuditLog(factory, Broken("127.0.0.1", 9, "tcp"))
    with caplog.at_level(logging.WARNING):
        row = log.record("sign_in", result="success", detail="detail-must-not-be-logged")
    with factory() as s:
        assert s.get(AuditEvent, row.id) is not None
    assert "syslog send failed" in caplog.text
    assert "detail-must-not-be-logged" not in caplog.text


def test_database_failure_propagates(factory) -> None:  # type: ignore[no-untyped-def]
    with factory() as s:
        s.execute(text("DROP TABLE audit_event"))
        s.commit()
    with pytest.raises(Exception, match="audit_event"):
        AuditLog(factory, None).record("sign_in", result="success")


def test_downgrade_refused(migrated_config: AppConfig) -> None:
    with pytest.raises(RuntimeError, match="cannot be downgraded"):
        command.downgrade(alembic_config(migrated_config.db_path), "base")
