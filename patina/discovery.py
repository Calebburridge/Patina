"""Finds devices, but only in ranges the user typed in."""

from __future__ import annotations

import asyncio
import contextlib
import ipaddress
import itertools
import re
import time

from .core import Core
from .errors import PatinaError
from .session import DeviceSession, Timeouts
from .transport import Target

MAX_ADDRESSES = 4096


def parse_ranges(text: str) -> list[str]:
    """Accepts 10.0.0.5, 10.0.0.0/24, 10.0.0.1-10.0.0.50 and 10.0.0.1-50, separated by commas or new lines."""
    out: dict[str, None] = {}
    for part in re.split(r"[,\s]+", re.sub(r"\s*-\s*", "-", text.strip())):
        if not part:
            continue
        try:
            if "/" in part:
                net = ipaddress.ip_network(part, strict=False)
                if net.num_addresses > MAX_ADDRESSES + 2:
                    raise ValueError(f"{part} has {net.num_addresses} addresses. The limit is {MAX_ADDRESSES}.")
                hosts = net.hosts()
            elif "-" in part:
                a, b = part.split("-", 1)
                lo = ipaddress.ip_address(a)
                hi = ipaddress.ip_address(b if "." in b or ":" in b else a.rsplit(".", 1)[0] + "." + b)
                if lo.version != hi.version or int(hi) < int(lo):
                    raise ValueError(f"{part} runs backwards.")
                if int(hi) - int(lo) >= MAX_ADDRESSES:
                    raise ValueError(f"{part} is too large. The limit is {MAX_ADDRESSES} addresses.")
                hosts = (type(lo)(i) for i in range(int(lo), int(hi) + 1))
            else:
                hosts = [ipaddress.ip_address(part)]
            for h in hosts:
                out[str(h)] = None
        except ValueError as exc:
            msg = str(exc)
            raise ValueError(msg if (part in msg and "limit" in msg) or "backwards" in msg else f"Not an address or range: {part}") from None
        if len(out) > MAX_ADDRESSES:
            raise ValueError(f"That is more than {MAX_ADDRESSES} addresses. Scan smaller ranges.")
    if not out:
        raise ValueError("Enter at least one address or range.")
    return list(out)


class Discovery:
    def __init__(self, core: Core):
        self.core = core
        self.scans: dict[int, dict] = {}
        self._ids = itertools.count(1)

    def start(self, hosts: list[str], ports: list[int], credential_id: int | None, allow_legacy: bool, user: str) -> int:
        sid = next(self._ids)
        for old in sorted(self.scans)[:-9]:
            self.scans.pop(old)
        self.scans[sid] = {"id": sid, "status": "running", "total": len(hosts), "done": 0, "found": [], "by": user,
                           "started_at": time.time()}  # fmt: skip
        self.scans[sid]["task"] = asyncio.ensure_future(self._run(sid, hosts, ports, credential_id, allow_legacy))
        return sid

    def view(self, sid: int) -> dict:
        return {k: v for k, v in self.scans[sid].items() if k != "task"}

    def cancel(self, sid: int) -> None:
        self.scans[sid]["task"].cancel()

    async def _run(self, sid: int, hosts, ports, cid, legacy) -> None:
        scan = self.scans[sid]
        limit = asyncio.Semaphore(100)
        logins = asyncio.Semaphore(20)

        async def one(host: str) -> None:
            async with limit:
                for port in ports:
                    hit = await self._probe(host, port)
                    if hit:
                        if cid:
                            async with logins:
                                await self._identify(hit, cid, legacy)
                        scan["found"].append(hit)
                        break
                scan["done"] += 1

        try:
            await asyncio.gather(*(one(h) for h in hosts))
            scan["status"] = "ok"
        except asyncio.CancelledError:
            scan["status"] = "cancelled"

    async def _probe(self, host: str, port: int) -> dict | None:
        try:
            reader, writer = await asyncio.wait_for(asyncio.open_connection(host, port), 2.5)
        except (OSError, TimeoutError, asyncio.TimeoutError):
            return None
        first = b""
        with contextlib.suppress(OSError, TimeoutError, asyncio.TimeoutError):
            first = await asyncio.wait_for(reader.read(256), 3)
        writer.close()
        proto = "ssh" if first.startswith(b"SSH-") else "telnet"
        known = self.core.db.val("SELECT name FROM devices WHERE host=? AND port=?", host, port)
        banner = first.split(b"\n")[0].decode("ascii", "replace").strip() if proto == "ssh" else ""
        return {"host": host, "port": port, "protocol": proto, "banner": banner[:80], "known": known, "name": "",
                "platform": "", "note": ""}  # fmt: skip

    async def _identify(self, hit: dict, cid: int, legacy: bool) -> None:
        """Log in once and ask for the version. Telnet is never tried, because it would expose the password."""
        if hit["known"]:
            return
        if hit["protocol"] == "telnet":
            hit["note"] = "Telnet only. Not logged in to, because that would send the password in clear text."
            return
        c = self.core.db.one("SELECT * FROM credentials WHERE id=?", cid)
        if not c:
            hit["note"] = "The credential no longer exists."
            return

        def sec(col):
            return self.core.vault.unseal(c[col], f"cred:{col}").decode() if c[col] else ""

        t = Target(hit["host"], hit["port"], "ssh", c["username"], sec("password"), sec("enable"), sec("private_key"),
                   sec("key_passphrase"), legacy, 8)  # fmt: skip
        s = DeviceSession(self.core.driver("generic"), t, self.core.check_host_key, None, Timeouts(8, 30, 15))
        try:
            await asyncio.wait_for(self._ask(s, hit), 60)
        except (TimeoutError, asyncio.TimeoutError):
            hit["note"] = "Logged in, but it did not answer in time."
        except PatinaError as exc:
            hit["note"] = str(exc)
        finally:
            await s.close()

    async def _ask(self, s: DeviceSession, hit: dict) -> None:
        await s.connect()
        hit["name"] = (s.host or "").split("@")[-1]
        for cmd in ("show version", "display version", "show system"):
            out = (await s.run(cmd)).output
            found = self.core.registry.detect(out)
            if found:
                hit["platform"] = found
                return
        hit["note"] = "Logged in, but the platform was not recognised."
