"""RFC 5424 syslog formatting and a small UDP/TCP sender.

UDP sends one datagram per message (RFC 5426). TCP uses octet-counting framing
(RFC 6587) over a short-lived connection per message; audit volume is low.
"""

from __future__ import annotations

import os
import re
import socket
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Literal

# local0. Not site-specific, so it lives in code.
FACILITY_LOCAL0 = 16

SEV_WARNING = 4
SEV_NOTICE = 5

# Private SD-ID "name@enterprise-number". 32473 is the example enterprise number
# from RFC 5612; replace it if Patina is ever given its own IANA PEN.
SD_ID = "patina@32473"
APP_NAME = "patina"

UDP_MAX_BYTES = 2048  # RFC 5426: receivers SHOULD accept 2048 octets
TCP_MAX_BYTES = 8192

_PRINTUSASCII = re.compile(r"[^\x21-\x7e]")
_BOM = "\ufeff"
_TRUNCATED = "...(truncated)"


def _header_field(value: str | None, max_len: int) -> str:
    """NILVALUE for empty, otherwise printable US-ASCII with no spaces, length-capped."""
    if not value:
        return "-"
    cleaned = _PRINTUSASCII.sub("_", value)[:max_len]
    return cleaned or "-"


def _sd_param_name(name: str) -> str:
    return re.sub(r'[^\x21-\x7e]|[=\]"]', "_", name)[:32]


def _sd_escape(value: str) -> str:
    # RFC 5424 section 6.3.3: escape '"', '\' and ']' inside PARAM-VALUE.
    return value.replace("\\", "\\\\").replace('"', '\\"').replace("]", "\\]")


@dataclass(frozen=True)
class SyslogMessage:
    severity: int
    msgid: str
    params: Mapping[str, str | None]
    text: str
    timestamp: datetime | None = None
    hostname: str | None = None
    procid: str | None = None
    facility: int = FACILITY_LOCAL0


def format_rfc5424(msg: SyslogMessage, max_bytes: int | None = None) -> bytes:
    """Render a message. If ``max_bytes`` is given, the longest SD value is cut to fit."""
    params = {k: v for k, v in msg.params.items() if v is not None}
    data = _render(msg, params)
    if max_bytes is None or len(data) <= max_bytes:
        return data
    # Shrink the longest parameter (normally "detail") until it fits.
    while len(data) > max_bytes and params:
        key = max(params, key=lambda k: len(params[k] or ""))
        current = params[key] or ""
        if len(current) <= len(_TRUNCATED):
            del params[key]
        else:
            overshoot = len(data) - max_bytes
            keep = max(0, len(current) - overshoot - len(_TRUNCATED) - 8)
            params[key] = current[:keep] + _TRUNCATED
        data = _render(msg, params)
    return data[:max_bytes]


def _render(msg: SyslogMessage, params: Mapping[str, str | None]) -> bytes:
    ts = (msg.timestamp or datetime.now(UTC)).astimezone(UTC)
    timestamp = ts.strftime("%Y-%m-%dT%H:%M:%S.%f") + "Z"
    pri = msg.facility * 8 + msg.severity
    header = " ".join(
        [
            f"<{pri}>1",
            timestamp,
            _header_field(msg.hostname or socket.gethostname(), 255),
            _header_field(APP_NAME, 48),
            _header_field(msg.procid or str(os.getpid()), 128),
            _header_field(msg.msgid, 32),
        ]
    )
    sd_params = "".join(
        f' {_sd_param_name(k)}="{_sd_escape(v)}"' for k, v in params.items() if v is not None
    )
    sd = f"[{SD_ID}{sd_params}]"
    return f"{header} {sd} {_BOM}{msg.text}".encode()


class SyslogSender:
    def __init__(
        self,
        host: str,
        port: int,
        protocol: Literal["udp", "tcp"],
        timeout: float = 2.0,
    ) -> None:
        self.host = host
        self.port = port
        self.protocol = protocol
        self.timeout = timeout

    @property
    def max_bytes(self) -> int:
        return UDP_MAX_BYTES if self.protocol == "udp" else TCP_MAX_BYTES

    def send(self, msg: SyslogMessage) -> None:
        """Send one message. Raises OSError if the network send fails."""
        data = format_rfc5424(msg, self.max_bytes)
        if self.protocol == "udp":
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                sock.settimeout(self.timeout)
                sock.sendto(data, (self.host, self.port))
        else:
            with socket.create_connection((self.host, self.port), timeout=self.timeout) as sock:
                sock.sendall(str(len(data)).encode("ascii") + b" " + data)
