"""A logged-in CLI session. Knows how to log in, find prompts, run commands and read whole outputs."""

from __future__ import annotations

import asyncio
import time
from collections.abc import Callable
from dataclasses import dataclass, field

import regex

from . import textproc
from .driver import RE_TIMEOUT, Driver, compile_re
from .errors import AuthError, CommandError, DeviceTimeout, SessionLost
from .secret import Secret
from .transport import HostKeyCheck, SSHTransport, Target, TelnetTransport, Transport
from .vault import VaultError

TAIL = 600


@dataclass
class Timeouts:
    silence: float = 30.0  # longest wait with no data at all
    command: float = 300.0  # longest total time for one command
    login: float = 40.0


@dataclass
class Result:
    command: str
    output: str
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    answered: list[str] = field(default_factory=list)


class DeviceSession:
    def __init__(self, driver: Driver, target: Target, check: HostKeyCheck, known_alg: str | None = None,
                 timeouts: Timeouts | None = None, on_text: Callable[[str], None] | None = None):  # fmt: skip
        self.driver, self.target, self.check, self.known_alg = driver, target, check, known_alg
        self.t = timeouts or Timeouts()
        self.on_text = on_text
        self.io: Transport | None = None
        self.buf = ""
        self.host: str | None = None
        self.mode = "user"
        self.login_text = ""
        self.more_re = compile_re(driver.paging["more"])
        self.confirm_re = [(compile_re(c["match"]), c["answer"]) for c in driver.confirmations]

    async def __aenter__(self) -> DeviceSession:
        await self.connect()
        return self

    async def __aexit__(self, *exc) -> None:
        await self.close()

    async def close(self) -> None:
        if self.io:
            await self.io.close()
            self.io = None

    # -- low level -------------------------------------------------------------------------

    @property
    def addr(self) -> str:
        return self.target.addr

    def _tail(self) -> str:
        """The current, unfinished line, as a terminal would show it."""
        raw = self.buf[-TAIL:]
        cut = raw.rfind("\n")
        return textproc.clean(raw[cut + 1 :] if cut >= 0 else raw)

    async def _pull(self, deadline: float, silence: float, doing: str) -> None:
        wait = min(silence, deadline - time.monotonic())
        try:
            if wait <= 0:
                raise TimeoutError
            assert self.io
            data = await asyncio.wait_for(self.io.read(), wait)
        except (TimeoutError, asyncio.TimeoutError):
            seen = self.target.scrub(self._tail().strip())
            why = (f"sent nothing for {silence:g} s" if deadline - time.monotonic() > 0.5
                   else "did not finish in the time allowed")  # fmt: skip
            raise DeviceTimeout(f"{self.addr} {why} while {doing}." + (f' Last line seen: "{seen[:120]}".' if seen else ""),
                                "The device may be busy or waiting for an answer.") from None  # fmt: skip
        except SessionLost:
            raise SessionLost(f"{self.addr} closed the session while {doing}.",
                              "Nothing from this command was kept.") from None  # fmt: skip
        self.buf += data
        if self.on_text:
            self.on_text(data)

    def _send(self, text: str) -> None:
        assert self.io
        try:
            self.io.write(text)
        except SessionLost:
            raise SessionLost(f"{self.addr} closed the session.") from None

    async def _send_secret(self, secret: Secret) -> None:
        """Decrypt, send, wipe."""
        assert self.io
        try:
            with secret.use() as buf:
                await self.io.write_secret(buf)
        except SessionLost:
            raise SessionLost(f"{self.addr} closed the session.") from None
        except VaultError as exc:
            raise AuthError(f"A saved password for {self.target.username} cannot be read: {exc}", "Enter it again in the credential.") from None
        self._send("\n")

    def _prompt_re(self, modes: tuple[str, ...], any_host: bool = False) -> regex.Pattern:
        host = None if any_host else self.host
        return compile_re("(?:" + "|".join(self.driver.prompt(m, host) for m in modes) + r")\s*")

    def _mode_of(self, prompt: str) -> str:
        for mode in ("config", "privileged", "user"):
            if compile_re(self.driver.prompt(mode) + r"\s*").fullmatch(prompt, timeout=RE_TIMEOUT):
                return mode
        return "user"

    # -- login -----------------------------------------------------------------------------

    async def connect(self) -> None:
        if self.target.protocol == "telnet":
            self.io = await TelnetTransport.open(self.target)
        else:
            self.io = await SSHTransport.open(self.target, self.check, self.known_alg)
        try:
            await self._login()
            await self._enable()
            await self._disable_paging()
        except BaseException:
            await self.close()
            raise

    async def _login(self) -> None:
        """Get past banners and any login prompts, then learn the exact prompt."""
        d = self.driver
        user_re, pass_re = compile_re(d.login["username"]), compile_re(d.login["password"])
        fail_re, key_re = compile_re(d.login["failure"]), compile_re(d.login["press_key"])
        any_prompt = self._prompt_re(("user", "privileged", "config"), any_host=True)
        deadline = time.monotonic() + self.t.login
        telnet = self.target.protocol == "telnet"
        sent_user = sent_pass = nudged = 0
        who = f"user {self.target.username} on {self.addr}"
        while True:
            tail = self._tail()
            if telnet or sent_pass:
                if sent_pass and fail_re.search(textproc.clean(self.buf[-TAIL:]), timeout=RE_TIMEOUT):
                    raise AuthError(f"Authentication failed for {who}.",
                                    "Check the credential assigned to this device or its group.")  # fmt: skip
                if pass_re.search(tail, timeout=RE_TIMEOUT):
                    if sent_pass:
                        raise AuthError(f"Authentication failed for {who} (asked for the password again).",
                                        "Check the credential assigned to this device or its group.")  # fmt: skip
                    sent_pass += 1
                    self.buf = ""
                    if not self.target.password:
                        raise AuthError(f"{self.addr} asks for a password, but the credential has none.",
                                        "Telnet cannot use SSH keys. Add a password to the credential, or use SSH.")  # fmt: skip
                    await self._send_secret(self.target.password)
                    continue
                if user_re.search(tail, timeout=RE_TIMEOUT):
                    if sent_user:
                        raise AuthError(f"Authentication failed for {who} (asked for the username again).",
                                        "Check the credential assigned to this device or its group.")  # fmt: skip
                    sent_user += 1
                    self.buf = ""
                    self._send(self.target.username + "\n")
                    continue
            if key_re.search(tail, timeout=RE_TIMEOUT):
                self.login_text += self.buf
                self.buf = ""
                self._send("\n")
                continue
            if any_prompt.fullmatch(tail, timeout=RE_TIMEOUT) and await self._quiet(0.15):
                break
            try:
                await self._pull(min(deadline, time.monotonic() + 4), 4, "logging in")
            except DeviceTimeout:
                if time.monotonic() >= deadline or nudged >= 4:
                    seen = self.target.scrub(self._tail().strip())
                    raise DeviceTimeout(
                        f"{self.addr} accepted the connection but never showed a {d.label} prompt."
                        + (f' Last line seen: "{seen[:120]}".' if seen else " It sent nothing."),
                        "The device may be hung, or the platform setting may be wrong.") from None  # fmt: skip
                nudged += 1
                self._send("\n")
        # A banner line can look like a prompt. The real one comes back when asked.
        self.login_text += self.buf
        self.buf = ""
        self._send("\n")
        while True:
            tail = self._tail()
            if "\n" in self.buf and any_prompt.fullmatch(tail, timeout=RE_TIMEOUT) and await self._quiet(0.1):
                break
            await self._pull(deadline, 15, "reading its prompt")
        self._learn(self._tail())
        self.buf = ""

    async def _quiet(self, seconds: float) -> bool:
        """True if nothing more arrives, so the text on screen really is a waiting prompt."""
        assert self.io
        try:
            data = await asyncio.wait_for(self.io.read(), seconds)
        except (TimeoutError, asyncio.TimeoutError):
            return True
        except SessionLost:
            raise SessionLost(f"{self.addr} closed the session.") from None
        self.buf += data
        if self.on_text:
            self.on_text(data)
        return False

    def _learn(self, prompt: str) -> None:
        prompt = prompt.strip()
        for mode in ("config", "privileged", "user"):
            named = self.driver.data["prompts"][mode].replace("{host}", f"(?P<h>{self.driver.host_pattern})")
            m = compile_re(named).fullmatch(prompt, timeout=RE_TIMEOUT)
            if m:
                self.mode = mode
                if mode != "config" or not self.host:
                    self.host = m["h"]
                return

    async def _enable(self) -> None:
        d = self.driver
        if not d.has_enable or self.mode != "user":
            return
        e = d.enable
        pass_re = compile_re(e["password"])
        user_re = compile_re(e["username"]) if e.get("username") else None
        fail_re = compile_re(e["failure"])
        prompt = self._prompt_re(("user", "privileged"))
        deadline = time.monotonic() + self.t.login
        self.buf = ""
        self._send(e["command"] + "\n")
        sent = False
        problem = f"The enable password was rejected on {self.addr} (logged in as {self.target.username})."
        while True:
            tail = self._tail()
            if fail_re.search(textproc.clean(self.buf[-TAIL:]), timeout=RE_TIMEOUT):
                raise AuthError(problem, "Check the enable password in the credential.")
            if pass_re.search(tail, timeout=RE_TIMEOUT):
                if sent:
                    raise AuthError(problem, "Check the enable password in the credential.")
                if not self.target.enable_password and not self.target.password:
                    raise AuthError(f"{self.addr} asks for an enable password, but the credential has none.",
                                    "Add an enable password to the credential.")  # fmt: skip
                sent = True
                self.buf = ""
                secret = self.target.enable_password or self.target.password
                assert secret
                await self._send_secret(secret)
            elif user_re and user_re.search(tail, timeout=RE_TIMEOUT):
                self.buf = ""
                self._send(self.target.username + "\n")
            elif (sent or "\n" in self.buf) and prompt.fullmatch(tail, timeout=RE_TIMEOUT):
                break
            await self._pull(deadline, 15, "entering enable mode")
        self._learn(self._tail())
        self.buf = ""
        if self.mode != "privileged":
            raise AuthError(f"{self.addr} stayed in user mode after \"{e['command']}\".",
                            "Check the account's privilege level and the enable password.")  # fmt: skip

    async def _disable_paging(self) -> None:
        # Errors are ignored on purpose: some models lack one of these commands. The pager handling
        # and the completeness check still catch a pager that stays on.
        for cmd in self.driver.paging["disable"]:
            await self.run(cmd, timeout=20, silence=15)

    # -- commands --------------------------------------------------------------------------

    async def run(self, command: str, *, timeout: float | None = None, silence: float | None = None,
                  confirm: bool = False, answers: list[dict] | None = None, any_host: bool = False,
                  raw_send: str | None = None) -> Result:  # fmt: skip
        """Send one command (or one multi-line unit) and wait for the prompt that follows it."""
        silence = silence or self.t.silence
        deadline = time.monotonic() + (timeout or self.t.command)
        await self._drain()
        self.buf = ""
        self._send(raw_send if raw_send is not None else command + "\n")
        first = command.split("\n")[0].strip()
        doing = f'running "{first[:60]}"'
        # In config mode the hostname may be what is being changed, so accept any name there.
        exact = self._prompt_re(("user", "privileged", "config"))
        loose = self._prompt_re(("user", "privileged", "config"), any_host=True)
        need = command.count("\n") + 1
        extra = [(compile_re(a["match"]), a["answer"]) for a in answers or []]
        res = Result(first, "")
        while True:
            tail = self._tail()
            if tail and self.buf.count("\n") >= need:
                if exact.fullmatch(tail, timeout=RE_TIMEOUT):
                    break
                if (any_host or self.mode == "config") and loose.fullmatch(tail, timeout=RE_TIMEOUT):
                    if await self._quiet(0.25):
                        break
                    continue
            if tail and self.buf.count("\n") >= 1:
                m = self.more_re.search(tail, timeout=RE_TIMEOUT)
                if m:
                    # Drop the pager text itself. Whatever erases it on screen is replayed by clean().
                    cut = self.buf.rfind("\n") + 1
                    self.buf = self.buf[:cut] + tail[: m.start()] + "\r"
                    self._send(self.driver.paging["key"])
                    await self._pull(deadline, silence, doing)
                    continue
                hit = next(((p, a) for p, a in extra if p.search(tail, timeout=RE_TIMEOUT)), None)
                if not hit:
                    hit = next(((p, a) for p, a in self.confirm_re if p.search(tail, timeout=RE_TIMEOUT)), None)
                    if hit and not confirm:
                        self._send("\x03")
                        raise CommandError(f'{self.addr} asked for confirmation after "{first[:80]}": "{tail.strip()[:160]}".',
                                           'Patina did not answer. To allow this, turn on "Answer confirmation prompts".'
                                           )  # fmt: skip
                if hit:
                    res.answered.append(f"{tail.strip()[:160]} -> {hit[1] or 'Enter'}")
                    self.buf += "\n"
                    self._send(hit[1] + "\n")
                    await self._pull(deadline, silence, doing)
                    continue
            await self._pull(deadline, silence, doing)
        prompt = self._tail().strip()
        cut = self.buf.rfind("\n")
        body = textproc.clean(self.buf[:cut])
        lines = body.split("\n")
        # The first line is the echo of the command, possibly redrawn by the device's line editor.
        head = first[:8]
        if lines and (not lines[0].strip() or head in lines[0] or "$" in lines[0]):
            lines = lines[1:]
        res.output = "\n".join(lines)
        self.buf = ""
        self._learn_after(prompt)
        res.errors, res.warnings = textproc.find_cli_problems(self.driver, res.output)
        return res

    async def _drain(self) -> None:
        while True:
            assert self.io
            try:
                data = await asyncio.wait_for(self.io.read(), 0.001)
            except (TimeoutError, asyncio.TimeoutError):
                return
            except SessionLost:
                raise SessionLost(f"{self.addr} closed the session.", "It may have hit an idle timeout.") from None
            if self.on_text:
                self.on_text(data)

    def _learn_after(self, prompt: str) -> None:
        self.mode = self._mode_of(prompt)
        named = self.driver.data["prompts"]["privileged"].replace("{host}", f"(?P<h>{self.driver.host_pattern})")
        if self.mode != "config":
            m = compile_re(named).fullmatch(prompt, timeout=RE_TIMEOUT)
            if m:
                self.host = m["h"]

    async def enter_config(self, command: str | None = None) -> Result:
        cmd = command or self.driver.config_mode["enter"]
        res = await self.run(cmd, any_host=True)
        if self.mode != "config":
            detail = "; ".join(res.errors) or res.output.strip()[:200] or "no message"
            raise CommandError(f'{self.addr} did not enter config mode with "{cmd}": {detail}.',
                               "Someone else may hold a config lock, or the account may lack rights.")  # fmt: skip
        return res

    async def exit_config(self) -> Result:
        res = await self.run(self.driver.config_mode["exit"], any_host=True, confirm=True)
        if self.mode == "config":
            raise CommandError(f"{self.addr} did not leave config mode: {res.output.strip()[:200]}")
        return res
