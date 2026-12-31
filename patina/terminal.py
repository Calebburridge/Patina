"""Interactive SSH and Telnet sessions in the browser."""

from __future__ import annotations

import asyncio
import contextlib
import json
import time

from fastapi import WebSocket, WebSocketDisconnect

from . import textproc
from .core import Core
from .driver import RE_TIMEOUT, compile_re
from .errors import PatinaError, SessionLost
from .secret import Secret
from .transport import SSHTransport, TelnetTransport

MAX_LOG = 5_000_000


class CommandTracker:
    """Works out which commands were run from what the device echoed, so tab completion and history are seen
    as the device saw them. Password prompts are not echoed, so passwords never show up here."""

    def __init__(self, driver):
        d = driver
        modes = "|".join(d.prompt(m) for m in ("config", "privileged", "user"))
        self.prompt = compile_re(rf"^(?:{modes})\s*(?P<cmd>\S.*)$")
        self.secret = compile_re(d.login["password"])
        self.line = ""
        self.typed = ""

    def input(self, text: str) -> None:
        """Remember what was typed since the last key whose echo cannot be predicted (Tab, arrows, ? and so on)."""
        for ch in text:
            if ch in "\x7f\x08":
                self.typed = self.typed[:-1]
            elif ch.isprintable() and ch != "?":
                self.typed = (self.typed + ch)[-12:]
            else:
                self.typed = ""

    def caught_up(self) -> bool:
        """True once the device has echoed what was typed, or is asking for a password, which it never echoes."""
        shown = textproc.clean(self.line)
        return shown.endswith(self.typed) or bool(self.secret.search(shown.strip(), timeout=RE_TIMEOUT))

    def output(self, text: str) -> None:
        self.line = (self.line + text)[-4000:]
        cut = self.line.rfind("\n")
        if cut >= 0:
            self.line = self.line[cut + 1:]

    def enter(self) -> str | None:
        shown = textproc.clean(self.line).strip()
        try:
            if self.secret.search(shown, timeout=RE_TIMEOUT):
                return None
            m = self.prompt.match(shown, timeout=RE_TIMEOUT)
        except TimeoutError:
            return None
        return m["cmd"].strip() if m else None


async def bridge(ws: WebSocket, core: Core, device_id: int, user: dict, ip: str) -> None:
    async def tell(kind: str, /, **data) -> None:
        with contextlib.suppress(Exception):
            await ws.send_text(json.dumps({"t": kind, **data}))

    try:
        d = core.device(device_id)
        drv = core.driver(d["platform"])
        target = core.target(d)
    except (KeyError, PatinaError, ValueError) as exc:
        await tell("error", message=str(exc).strip("'"))
        return
    size = (120, 32)
    log_on = bool(core.db.setting("log_terminals"))
    try:
        if d["protocol"] == "telnet":
            io = await TelnetTransport.open(target, size)
        else:
            known = core.db.val("SELECT algorithm FROM host_keys WHERE host=? AND port=?", d["host"], d["port"])
            io = await SSHTransport.open(target, core.check_host_key, known, size)
    except PatinaError as exc:
        core.db.audit(user["username"], "terminal.failed", d["name"], ip=ip, device_id=device_id, detail=str(exc))
        await tell("error", message=str(exc), kind=exc.kind)
        return
    tid = core.db.insert("terminals", username=user["username"], device_id=device_id, device_name=d["name"], started_at=time.time())
    core.db.audit(user["username"], "terminal.open", d["name"], ip=ip, device_id=device_id,
                  detail={"protocol": d["protocol"], "address": target.addr, "login": target.username})  # fmt: skip
    await tell("ready", name=d["name"], address=target.addr, protocol=d["protocol"], legacy=io.used_legacy,
               logging=log_on, enable=bool(target.enable_password) and drv.has_enable)  # fmt: skip
    tracker = CommandTracker(drv)
    transcript: list[str] = []
    logged = 0
    state = {"log": log_on}

    async def send_secret(secret: Secret, end: str) -> None:
        with secret.use() as buf:
            await io.write_secret(buf)
        io.write(end)

    async def from_device() -> None:
        nonlocal logged
        login = _TelnetLogin(drv, target) if d["protocol"] == "telnet" else None
        while True:
            text = await io.read()
            tracker.output(text)
            if state["log"] and logged < MAX_LOG:
                transcript.append(text)
                logged += len(text)
            await ws.send_text(json.dumps({"t": "out", "d": text}))
            if login:
                answer = login.feed(text)
                if answer is not None:
                    if isinstance(answer, Secret):
                        await send_secret(answer, "\n")
                    else:
                        io.write(answer + "\n")

    async def from_user() -> None:
        while True:
            msg = json.loads(await ws.receive_text())
            kind = msg.get("t")
            if kind == "in":
                data = str(msg.get("d", ""))[:65536]
                # A paste holds several lines. Each one is read back from the echo before the next is sent.
                for piece in data.replace("\r\n", "\r").replace("\n", "\r").splitlines(keepends=True):
                    text = piece.removesuffix("\r")
                    if text:
                        tracker.input(text)
                        io.write(text)
                    if text != piece:
                        # On a slow link, Enter gets here before the echo. Reading the line too early would cut the command short.
                        note(tracker.enter() if await echoed() else "(input the device did not echo)")
                        tracker.typed = ""
                        io.write("\r")
            elif kind == "resize":
                io.resize(max(20, min(500, int(msg["cols"]))), max(5, min(300, int(msg["rows"]))))
            elif kind == "enable" and target.enable_password:
                await send_secret(target.enable_password, "\r")
            elif kind == "log":
                state["log"] = bool(msg.get("on"))
                core.db.audit(user["username"], "terminal.logging", d["name"], ip=ip, device_id=device_id,
                              detail="on" if state["log"] else "off")  # fmt: skip

    async def echoed() -> bool:
        """Wait for the device to show what was typed. Only what it shows is ever written to the audit log."""
        for _ in range(100):
            if tracker.caught_up():
                return True
            await asyncio.sleep(0.02)
        return False

    def note(cmd: str | None) -> None:
        if cmd:
            core.db.audit(user["username"], "terminal.command", d["name"], ip=ip, device_id=device_id,
                          detail=core.masker.mask_line(drv, cmd))  # fmt: skip

    async def still_allowed() -> None:
        """Ends the session if the user is disabled, demoted or signed out."""
        while True:
            await asyncio.sleep(5)
            row = core.db.one("SELECT u.role, u.disabled FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=? "
                              "AND s.expires_at>?", user["token_hash"], time.time())  # fmt: skip
            if not row or row["disabled"] or row["role"] == "viewer":
                await tell("error", message="Your access ended, so Patina closed this session.")
                return

    tasks = [asyncio.ensure_future(f()) for f in (from_device, from_user, still_allowed)]
    try:
        done, _ = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
        for t in done:
            exc = t.exception()
            if isinstance(exc, SessionLost):
                await tell("closed", message="The device closed the session.")
            elif exc and not isinstance(exc, (WebSocketDisconnect, RuntimeError, ValueError, KeyError)):
                raise exc
    finally:
        for t in tasks:
            t.cancel()
        await io.close()
        body = target.scrub(textproc.clean("".join(transcript)))
        core.db.update("terminals", tid, ended_at=time.time(), log=core.vault.seal_text(body, "terminal") if body else None)
        core.db.audit(user["username"], "terminal.close", d["name"], ip=ip, device_id=device_id)


class _TelnetLogin:
    """Types the saved username and password once each, then gets out of the way."""

    def __init__(self, drv, target):
        self.steps = [(compile_re(drv.login["username"]), target.username), (compile_re(drv.login["password"]), target.password or "")]
        self.buf = ""
        self.left = 4000

    def feed(self, text: str) -> str | Secret | None:
        if not self.steps or self.left <= 0:
            return None
        self.left -= len(text)
        self.buf = (self.buf + text)[-300:]
        line = textproc.clean(self.buf.rsplit("\n", 1)[-1])
        for i, (pattern, answer) in enumerate(self.steps):
            if pattern.search(line, timeout=RE_TIMEOUT):
                self.steps = self.steps[i + 1:]
                self.buf = ""
                return answer
        return None
