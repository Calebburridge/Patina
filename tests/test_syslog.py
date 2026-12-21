"""RFC 5424 formatting and UDP/TCP transport, on loopback only."""

from __future__ import annotations

import re
import socket
import threading
from datetime import UTC, datetime

import pytest

from app.audit.syslog import (
    SD_ID,
    TCP_MAX_BYTES,
    UDP_MAX_BYTES,
    SyslogMessage,
    SyslogSender,
    format_rfc5424,
)

TS = datetime(2026, 12, 21, 9, 30, 0, 123456, tzinfo=UTC)

# <PRI>VERSION SP TIMESTAMP SP HOSTNAME SP APP-NAME SP PROCID SP MSGID SP SD SP BOM MSG
RFC5424 = re.compile(
    r"^<(?P<pri>\d{1,3})>1 (?P<ts>\S+) (?P<host>\S+) (?P<app>\S+) (?P<proc>\S+) "
    r"(?P<msgid>\S+) (?P<sd>\[.*\]) \ufeff(?P<msg>.*)$",
    re.S,
)


def _msg(**kw) -> SyslogMessage:  # type: ignore[no-untyped-def]
    base = dict(
        severity=5,
        msgid="sign_in",
        params={"event": "sign_in"},
        text="hello",
        timestamp=TS,
        hostname="patina-host",
        procid="123",
    )
    base.update(kw)
    return SyslogMessage(**base)  # type: ignore[arg-type]


def test_header_fields() -> None:
    m = RFC5424.match(format_rfc5424(_msg()).decode())
    assert m is not None
    assert m["pri"] == str(16 * 8 + 5)
    assert m["ts"] == "2026-12-21T09:30:00.123456Z"
    assert (m["host"], m["app"], m["proc"], m["msgid"]) == (
        "patina-host",
        "patina",
        "123",
        "sign_in",
    )
    assert m["sd"] == f'[{SD_ID} event="sign_in"]'
    assert m["msg"] == "hello"


def test_non_utc_timestamp_converted() -> None:
    from datetime import timedelta, timezone

    local = TS.astimezone(timezone(timedelta(hours=-7)))
    m = RFC5424.match(format_rfc5424(_msg(timestamp=local)).decode())
    assert m is not None and m["ts"] == "2026-12-21T09:30:00.123456Z"


def test_sd_values_escaped() -> None:
    out = format_rfc5424(_msg(params={"detail": 'a"b\\c]d'})).decode()
    assert '[patina@32473 detail="a\\"b\\\\c\\]d"]' in out


def test_none_params_omitted_and_names_sanitised() -> None:
    out = format_rfc5424(_msg(params={"device": None, 'we ird="]': "x"})).decode()
    assert "device" not in out
    assert 'we_ird___="x"' in out


def test_header_fields_sanitised() -> None:
    m = RFC5424.match(format_rfc5424(_msg(hostname="bad host", msgid="")).decode())
    assert m is not None
    assert m["host"] == "bad_host"
    assert m["msgid"] == "-"


@pytest.mark.parametrize("limit", [UDP_MAX_BYTES, TCP_MAX_BYTES])
def test_long_detail_truncated_to_fit(limit: int) -> None:
    out = format_rfc5424(_msg(params={"event": "push", "detail": "x" * 20000}), limit)
    assert len(out) <= limit
    text = out.decode()
    assert "...(truncated)" in text
    assert RFC5424.match(text) is not None
    assert 'event="push"' in text


def test_short_message_not_truncated() -> None:
    assert b"truncated" not in format_rfc5424(_msg(), UDP_MAX_BYTES)


def test_udp_send() -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as srv:
        srv.bind(("127.0.0.1", 0))
        srv.settimeout(2)
        SyslogSender("127.0.0.1", srv.getsockname()[1], "udp").send(_msg())
        data, _ = srv.recvfrom(4096)
    assert data == format_rfc5424(_msg())


def test_tcp_send_uses_octet_counting() -> None:
    received: list[bytes] = []
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as srv:
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        srv.settimeout(2)

        def accept() -> None:
            conn, _ = srv.accept()
            with conn:
                chunks = []
                while chunk := conn.recv(4096):
                    chunks.append(chunk)
                received.append(b"".join(chunks))

        t = threading.Thread(target=accept)
        t.start()
        SyslogSender("127.0.0.1", srv.getsockname()[1], "tcp").send(_msg())
        t.join(timeout=5)

    expected = format_rfc5424(_msg())
    assert received == [str(len(expected)).encode() + b" " + expected]


def test_tcp_connection_refused_raises_oserror() -> None:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]  # bound but not listening
    with pytest.raises(OSError):
        SyslogSender("127.0.0.1", port, "tcp", timeout=0.5).send(_msg())
