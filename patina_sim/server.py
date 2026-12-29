"""SSH and Telnet listeners for simulated devices, and the control channel used to break them."""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import socket
import sys
from pathlib import Path

import asyncssh

from .console import Closed, Console
from .device import FAULTS, SimDevice

log = logging.getLogger("patina_sim")


class _Server(asyncssh.SSHServer):
    def __init__(self, dev: SimDevice):
        self.dev = dev

    def connection_made(self, conn):
        self.conn = conn
        if self.dev.fault == "refuse" or self.dev.cut_off:
            conn.abort()

    def begin_auth(self, username):
        return True

    def password_auth_supported(self):
        return not self.dev.spec.get("kbdint")

    def validate_password(self, username, password):
        d = self.dev
        d.auth_log.append("password")
        return d.fault != "auth_fail" and username == d.username and password == d.password

    def public_key_auth_supported(self):
        return bool(self.dev.authorized_key)

    def validate_public_key(self, username, key):
        self.dev.auth_log.append("key")
        want = asyncssh.import_public_key(self.dev.authorized_key)
        return username == self.dev.username and key.public_data == want.public_data

    def kbdint_auth_supported(self):
        return bool(self.dev.spec.get("kbdint"))

    def get_kbdint_challenge(self, username, lang, submethods):
        return ("", "", "", [("Password: ", False)])

    def validate_kbdint_response(self, username, responses):
        return len(responses) == 1 and self.validate_password(username, responses[0])


class _Session(asyncssh.SSHServerSession):
    def __init__(self, dev: SimDevice):
        self.dev = dev
        self.user = dev.username

    def connection_made(self, chan):
        self.chan = chan
        self.user = chan.get_extra_info("username") or self.user
        self.con = Console(chan.write, lambda: chan.exit(0))

    def pty_requested(self, term_type, term_size, term_modes):
        return True

    def shell_requested(self):
        return True

    def session_started(self):
        self.task = asyncio.ensure_future(run_cli(self.dev, self.con, self.user))

    def data_received(self, data, datatype):
        self.con.feed(data)

    def eof_received(self):
        self.con.eof()
        return False

    def connection_lost(self, exc):
        self.con.eof()


async def run_cli(dev: SimDevice, con: Console, user: str) -> None:
    dev.logins += 1
    if dev.fault == "slow":
        con.delay, con.chunk = 0.03, 400
    cli = dev.cli(dev, con, user)
    if dev.fault == "drop_on_config":
        inner, count = cli.config_line, 0

        async def config_line(raw):
            nonlocal count
            count += 1
            await inner(raw)
            if count >= 3:
                con.close()
                raise Closed

        cli.config_line = config_line  # type: ignore[method-assign]
    try:
        await cli.run()
    except Closed:
        pass
    except Exception:
        log.exception("simulated session on %s failed", dev.name)
    finally:
        if dev.locked_by is cli:
            dev.locked_by = None
        con.close()


IAC, WILL, WONT, DO, DONT, SB, SE = 255, 251, 252, 253, 254, 250, 240


async def telnet_session(dev: SimDevice, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    con = Console(lambda t: None if writer.is_closing() else writer.write(t.encode()), writer.close)
    if dev.fault == "refuse" or dev.cut_off:
        writer.close()
        return
    writer.write(bytes([IAC, WILL, 1, IAC, WILL, 3, IAC, DO, 24, IAC, DO, 31]))

    async def pump():
        pending = b""
        while True:
            try:
                data = await reader.read(65536)
            except OSError:
                data = b""
            if not data:
                con.eof()
                return
            data, out, i = pending + data, bytearray(), 0
            pending = b""
            while i < len(data):
                if data[i] != IAC:
                    out.append(data[i])
                    i += 1
                elif i + 1 < len(data) and data[i + 1] == SB:
                    end = data.find(bytes([IAC, SE]), i)
                    if end < 0:
                        pending = data[i:]
                        break
                    i = end + 2
                elif i + 2 < len(data):
                    i += 3
                else:
                    pending = data[i:]
                    break
            con.feed(out.decode("utf-8", "replace"))

    task = asyncio.ensure_future(pump())
    try:
        if dev.fault == "hang_connect":
            await asyncio.sleep(3600)
        con.write("\n" + dev.spec.get("banner", "User Access Verification") + "\n\n")
        for _ in range(3):
            user = await con.readline(dev.cli.login_user)
            password = await con.readline(dev.cli.login_pass, echo=False)
            if dev.fault != "auth_fail" and user == dev.username and password == dev.password:
                await run_cli(dev, con, user)
                return
            await asyncio.sleep(0.05)
            con.write(dev.cli.login_fail)
    except Closed:
        pass
    finally:
        task.cancel()
        with contextlib.suppress(Exception):
            await writer.drain()
            writer.close()


class Fleet:
    def __init__(self, devices: list[SimDevice], state_file: Path | None = None, control_port: int = 0,
                 syslog: tuple[str, int] | None = None):  # fmt: skip
        self.devices = {d.name: d for d in devices}
        self.state_file, self.control_port, self.syslog = state_file, control_port, syslog
        self.servers: dict[str, list] = {}
        self._dirty = False
        self._rsa = asyncssh.generate_private_key("ssh-rsa", key_size=2048)
        self._keys: dict[str, asyncssh.SSHKey] = {}
        self._control: asyncio.Server | None = None
        self._udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self._saver: asyncio.Task | None = None

    async def start(self) -> None:
        raise_file_limit()
        saved = {}
        if self.state_file and self.state_file.exists():
            with contextlib.suppress(ValueError, OSError):
                saved = json.loads(self.state_file.read_text(encoding="utf-8"))
        for d in self.devices.values():
            key = saved.get("keys", {}).get(d.name)
            self._keys[d.name] = (asyncssh.import_private_key(key) if key
                                  else self._rsa if d.spec.get("legacy") else asyncssh.generate_private_key("ssh-ed25519"))  # fmt: skip
            if d.name in saved.get("devices", {}):
                d.load_state(saved["devices"][d.name])
            d.on_change = self._changed
            await self._listen(d)
        self._control = await asyncio.start_server(self._handle_control, "127.0.0.1", self.control_port)
        self.control_port = self._control.sockets[0].getsockname()[1]
        if self.state_file:
            self._saver = asyncio.ensure_future(self._save_loop())
            self._dirty = True

    async def _listen(self, d: SimDevice) -> None:
        for s in self.servers.pop(d.name, []):
            s.close()
        out = []
        if d.fault == "refuse":
            return
        if d.fault == "hang_connect":

            async def silent(reader, writer):
                with contextlib.suppress(Exception):
                    await reader.read()
                    await asyncio.sleep(3600)

            out.append(await asyncio.start_server(silent, d.host, d.ssh_port))
        else:
            key = asyncssh.generate_private_key("ssh-ed25519") if d.fault == "hostkey" else self._keys[d.name]
            algs = {}
            if d.spec.get("legacy"):
                algs = {"kex_algs": ["diffie-hellman-group14-sha1", "diffie-hellman-group1-sha1"],
                        "encryption_algs": ["aes128-cbc", "3des-cbc"], "mac_algs": ["hmac-sha1"],
                        "signature_algs": ["ssh-rsa"]}  # fmt: skip
            out.append(await asyncssh.create_server(
                lambda: _ServerWithSession(d), d.host, d.ssh_port, server_host_keys=[key], server_version="Sim",
                login_timeout=30, line_editor=False, gss_host=None, reuse_address=sys.platform != "win32", **algs))  # fmt: skip
        if not d.ssh_port:
            d.ssh_port = out[0].sockets[0].getsockname()[1]
        if d.telnet_port:
            out.append(await asyncio.start_server(lambda r, w: telnet_session(d, r, w), d.host, d.telnet_port))
        self.servers[d.name] = out

    async def stop(self) -> None:
        for group in self.servers.values():
            for s in group:
                s.close()
        if self._control:
            self._control.close()
        if self._saver:
            self._saver.cancel()
            self._save()

    # -- state and events ------------------------------------------------------------------

    def _changed(self, d: SimDevice) -> None:
        self._dirty = True
        if self.syslog and d.spec.get("syslog", True):
            tag = {"junos": "mgd[4411]: UI_COMMIT: User 'someone' requested 'commit' operation",
                   "nxos": "%VSHD-5-VSHD_SYSLOG_CONFIG_I: Configured from vty by admin",
                   "asa": "%ASA-5-111008: User 'admin' executed the 'configure terminal' command.",
                   "comware": "CFGMAN/5/CFGMAN_CFGCHANGED: Configuration changed.",
                   }.get(d.platform, f"%SYS-5-CONFIG_I: Configured from console by {d.changed_by}")  # fmt: skip
            with contextlib.suppress(OSError):
                self._udp.sendto(f"<189>1: {d.hostname}: {tag}".encode(), self.syslog)

    async def _save_loop(self) -> None:
        while True:
            await asyncio.sleep(1)
            if self._dirty:
                self._save()

    def _save(self) -> None:
        self._dirty = False
        if not self.state_file:
            return
        data = {"devices": {n: d.to_state() for n, d in self.devices.items()},
                "keys": {n: k.export_private_key().decode() for n, k in self._keys.items()}}  # fmt: skip
        tmp = self.state_file.with_suffix(".tmp")
        tmp.write_text(json.dumps(data), encoding="utf-8")
        with contextlib.suppress(OSError):
            tmp.replace(self.state_file)

    # -- control ---------------------------------------------------------------------------

    async def set_fault(self, name: str, fault: str) -> None:
        d = self.devices[name]
        relisten = {"hostkey", "refuse", "hang_connect"}
        old, d.fault = d.fault, fault
        d.cut_off = d.cut_off and fault == "cutoff"
        if (old in relisten or fault in relisten) and old != fault:
            await self._listen(d)
        self._dirty = True

    async def command(self, req: dict) -> dict:
        verb = req.get("cmd")
        if verb == "list":
            return {"ok": True, "faults": FAULTS, "devices": [
                {"name": d.name, "platform": d.driver, "host": d.host, "ssh": d.ssh_port, "telnet": d.telnet_port,
                 "fault": d.fault, "hostname": d.hostname} for d in self.devices.values()]}  # fmt: skip
        names = list(self.devices) if req.get("name") == "all" else [req.get("name", "")]
        for name in names:
            if name not in self.devices:
                return {"ok": False, "error": f"No simulated device named {name!r}. Run: patina sim list"}
        if verb in ("fault", "clear"):
            fault = "" if verb == "clear" else req.get("fault", "")
            if fault and fault not in FAULTS:
                return {"ok": False, "error": f"Unknown fault {fault!r}. Choose from: {', '.join(FAULTS)}"}
            for name in names:
                await self.set_fault(name, fault)
            return {"ok": True, "message": f"{len(names)} device(s): {fault or 'healthy'}"}
        if verb == "change":
            what = [self.devices[n].outside_change(req.get("text", "")) for n in names]
            return {"ok": True, "message": f"Changed {what[0]} on {names[0]}" + (f" and {len(names) - 1} more" if len(names) > 1 else "")}
        return {"ok": False, "error": f"Unknown command {verb!r}"}

    async def _handle_control(self, reader, writer) -> None:
        with contextlib.suppress(Exception):
            line = await reader.readline()
            try:
                answer = await self.command(json.loads(line))
            except (ValueError, KeyError, OSError) as exc:
                answer = {"ok": False, "error": str(exc)}
            writer.write(json.dumps(answer).encode() + b"\n")
            await writer.drain()
        writer.close()


class _ServerWithSession(_Server):
    def session_requested(self):
        return _Session(self.dev)


def raise_file_limit() -> None:
    """Each device needs a listening socket. The default limit on Linux is often 1024."""
    if sys.platform == "win32":
        return
    import resource

    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    if soft < 8192:
        with contextlib.suppress(ValueError, OSError):
            resource.setrlimit(resource.RLIMIT_NOFILE, (min(8192, hard), hard))
