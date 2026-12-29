"""What Patina does on one device: read its config, and change it safely. No database access here."""

from __future__ import annotations

import asyncio
import re
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field

import regex

from . import textproc
from .driver import RE_TIMEOUT, Driver
from .errors import CaptureError, CommandError, DeviceTimeout, PatinaError, SessionLost
from .session import DeviceSession, Result

READ_ONLY = re.compile(r"^\s*(?:show|display|ping|traceroute|tracert|dir|more|verify)\b(?!.*\|\s*(?:redirect|tee|append|save))", re.I)

# Waits between attempts to log in again after a change.
RETRY_DELAYS = [2.0, 4.0]

OpenSession = Callable[[], Awaitable[DeviceSession]]


def is_read_only(units: list[str]) -> bool:
    return bool(units) and all(READ_ONLY.match(u) for u in units)


@dataclass
class Capture:
    running: str
    startup: str | None = None
    facts: dict[str, str] = field(default_factory=dict)
    notes: list[str] = field(default_factory=list)


async def _read_config(s: DeviceSession, kind: str) -> str:
    """Try the driver's commands in order. The first one the device accepts wins."""
    commands = s.driver.commands[kind]
    for n, cmd in enumerate(commands):
        res = await s.run(cmd)
        text = textproc.tidy_capture(s.driver, res.output)
        refused = len(text.split("\n")) < 8 and any(
            p.search(ln, timeout=RE_TIMEOUT)
            for ln in text.split("\n") for p in (*s.driver.capture_error_re, *s.driver.error_re))  # fmt: skip
        if refused and n + 1 < len(commands):
            continue
        textproc.check_complete(s.driver, text, cmd, kind)
        return text
    raise CaptureError("No command returned a config.")


async def capture(s: DeviceSession, previous_lines: int = 0, with_startup: bool = True,
                  with_facts: bool = True) -> Capture:  # fmt: skip
    d = s.driver
    text = await _read_config(s, "running")
    cap = Capture(text)
    count = text.count("\n")
    shrunk = previous_lines >= 20 and count < previous_lines * 0.6
    if d.complete["method"] == "double_read" or shrunk:
        # Nothing in this platform's output marks its end, or it got suspiciously short. Read it again.
        again = await _read_config(s, "running")
        if textproc.normalize(d, text) != textproc.normalize(d, again):
            third = await _read_config(s, "running")
            if textproc.normalize(d, again) != textproc.normalize(d, third):
                raise CaptureError(
                    f"Reading the config several times gave different results ({count}, {again.count(chr(10))} and "
                    f"{third.count(chr(10))} lines).", "The capture is unreliable and was discarded.")  # fmt: skip
            again = third
        cap.running = again
        count = again.count("\n")
        if previous_lines >= 20 and count < previous_lines * 0.6:
            cap.notes.append(f"The config shrank from {previous_lines} to {count} lines. A second read confirmed it.")
    if with_startup and d.commands.get("startup"):
        try:
            cap.startup = await _read_config(s, "startup")
        except CaptureError as exc:
            cap.notes.append(f"Startup config not captured: {exc.message}")
    if with_facts and d.facts.get("command"):
        res = await s.run(d.facts["command"], timeout=60)
        for key in ("version", "model", "serial"):
            pattern = d.facts.get(key)
            m = regex.search(pattern, res.output, regex.MULTILINE, timeout=RE_TIMEOUT) if pattern else None
            if m:
                cap.facts[key] = m[1].strip()
    if s.host:
        cap.facts["hostname"] = s.host.split("@")[-1].split("/")[0]
    return cap


def startup_differs(d: Driver, running: str, startup: str, extra=()) -> bool:
    return textproc.normalize(d, running, extra, True) != textproc.normalize(d, startup, extra, True)


@dataclass
class ChangeSpec:
    units: list[str]
    mode: str = "config"  # "config", "exec" or "load" (native full replace)
    save: bool = False
    use_safety: bool = True
    revert_minutes: int = 5
    stop_on_error: bool = True
    answer_prompts: bool = False
    name: str = "patina"


@dataclass
class Step:
    command: str
    output: str = ""
    status: str = "ok"  # ok, warning or error
    messages: list[str] = field(default_factory=list)


@dataclass
class ChangeResult:
    status: str = "ok"  # ok, failed, reverted (failed, and the device is back as it was) or unknown
    message: str = ""
    steps: list[Step] = field(default_factory=list)
    sent: int = 0
    warnings: int = 0
    device_diff: str = ""
    saved: bool | None = None
    pending_revert: bool = False


def safety_status(d: Driver, running: str, mode: str = "config") -> dict:
    """What protects this change on this device. Shown in the preview, before anything is sent.

    level: "timed" undoes the change when access is lost, "partial" only undoes rejected lines, "setup" could be timed once
    the lines in `setup` are on the device, and "none" has nothing."""
    s = d.safety
    if mode == "exec":
        return {"active": False, "label": "None: commands run directly", "detail": "Commands take effect when they run.", "level": "none"}
    if s["kind"] == "none":
        return {"active": False, "label": s["label"], "detail": s["detail"], "level": "none"}
    if s.get("requires") and not regex.search(s["requires"], running, timeout=RE_TIMEOUT):
        return {"active": False, "label": "No safety net on this device", "detail": s["requires_hint"], "setup": s.get("setup", []),
                "level": "setup" if s.get("setup") else "none"}  # fmt: skip
    return {"active": True, "label": s["label"], "detail": s["detail"], "level": "timed" if s["kind"] == "timed_revert" else "partial"}


def framing(d: Driver, running: str, spec: ChangeSpec) -> dict:
    """Every command Patina adds around the user's lines, in order, so that the preview can show them.
    A test compares this with what is really sent on every platform."""

    def text(items) -> list[str]:
        cmds = [i if isinstance(i, str) else i["command"] for i in items if i]
        return [c.replace("{minutes}", str(spec.revert_minutes)).replace("{name}", spec.name) for c in cmds]

    login = text([d.enable, *d.paging.get("disable", [])])
    save = text([d.data.get("save")])
    reads = [*d.commands["running"], *d.commands.get("startup", [])]
    if spec.mode == "exec":
        return {"login": login, "before": [], "after": [], "confirm": [], "save": save, "on_reject": [], "reads": reads}
    active = spec.use_safety and safety_status(d, running, spec.mode)["active"]
    sf: dict = d.safety if active else {}
    enter, leave = d.config_mode["enter"], d.config_mode["exit"]
    before = [*sf.get("before", []), sf.get("enter") or enter, *sf.get("after_enter", [])]
    if spec.mode == "load":
        before.append(d.restore["enter"])
    after = [sf.get("preview"), sf.get("check"), sf.get("commit"), leave, *sf.get("commit_exec", [])]
    confirm = [enter, *sf["confirm_config"], leave] if sf.get("confirm_config") else sf.get("confirm", [])
    on_reject = [*sf["abort_config"], leave] if sf.get("abort_config") else [leave, *sf.get("abort", [])]
    return {"login": login, "before": text(before), "after": text(after), "confirm": text(confirm), "save": save,
            "on_reject": text(on_reject), "reads": reads}  # fmt: skip


class _Change:
    def __init__(self, open_session: OpenSession, spec: ChangeSpec, driver: Driver, running: str,
                 progress: Callable[[int, str], None]):  # fmt: skip
        self.open, self.spec, self.d, self.progress = open_session, spec, driver, progress
        self.res = ChangeResult()
        active = spec.use_safety and spec.mode != "exec" and safety_status(driver, running, spec.mode)["active"]
        self.safety: dict = driver.safety if active else {}
        self.timed = self.safety.get("kind") == "timed_revert"
        self._armed_at: float | None = None
        self.committing = False

    @property
    def armed(self) -> bool:
        return self._armed_at is not None

    @armed.setter
    def armed(self, on: bool) -> None:
        self._armed_at = time.monotonic() if on and self._armed_at is None else self._armed_at

    def _expired(self) -> bool:
        """The device's own timer has run out, so it has already undone the change."""
        return self.timed and self.armed and time.monotonic() - self._armed_at >= self.spec.revert_minutes * 60 - 2

    def _fmt(self, cmd: str) -> str:
        return cmd.replace("{minutes}", str(self.spec.revert_minutes)).replace("{name}", self.spec.name)

    def _record(self, r: Result, *, ignore_errors: bool = False) -> Step:
        step = Step(r.command, r.output.strip("\n"))
        if r.answered:
            step.messages += [f"Answered: {a}" for a in r.answered]
        if r.errors and not ignore_errors:
            step.status = "error"
            step.messages += r.errors
        elif r.warnings:
            step.status = "warning"
            step.messages += r.warnings
            self.res.warnings += len(r.warnings)
        self.res.steps.append(step)
        return step

    async def _special(self, s: DeviceSession, item: str | dict) -> Step:
        """A command from the driver file, with an optional text that proves it worked."""
        item = {"command": item} if isinstance(item, str) else item
        r = await s.run(self._fmt(item["command"]), timeout=item.get("timeout", 90), confirm=True,
                        answers=item.get("answers"), any_host=True,
                        silence=item.get("timeout", 90))  # fmt: skip
        step = self._record(r)
        if item.get("reject") and regex.search(item["reject"], r.output, timeout=RE_TIMEOUT):
            step.status = "error"
            step.messages.append(r.output.strip()[-200:])
        if item.get("expect") and not regex.search(item["expect"], r.output, timeout=RE_TIMEOUT):
            step.status = "error"
            if not r.errors:
                step.messages.append("The device did not report success: " + (r.output.strip()[-200:] or "no output"))
        return step

    async def run(self) -> ChangeResult:
        spec, res = self.spec, self.res
        s = await self.open()
        try:
            if spec.mode == "exec":
                await self._send_units(s)
                if res.status == "ok" and spec.save:
                    await self._save(s)
                return res
            ok = await self._prepare(s)
            if ok:
                await self._apply(s)
        except (SessionLost, DeviceTimeout, CommandError) as exc:
            await self._interrupted(s, exc)
        finally:
            await s.close()
        if res.status == "ok":
            await self._verify_and_confirm()
        return res

    async def _leave(self, s: DeviceSession) -> None:
        self._record(await s.exit_config(), ignore_errors=True)

    async def _prepare(self, s: DeviceSession) -> bool:
        for cmd in self.safety.get("before", []):
            step = await self._special(s, cmd)
            if step.status == "error":
                return self._nothing_sent(f'The safety net could not be set up with "{self._fmt(cmd)}": '
                                          + "; ".join(step.messages))  # fmt: skip
            self.armed = True
        enter = self._fmt(self.safety.get("enter") or self.d.config_mode["enter"])
        self._record(await s.enter_config(enter))
        if self.safety.get("enter"):
            self.armed = True
        for cmd in self.safety.get("after_enter", []):
            step = await self._special(s, cmd)
            if step.status == "error":
                await self._leave(s)
                return self._nothing_sent(f'The safety net could not be set up with "{self._fmt(cmd)}": '
                                          + "; ".join(step.messages))  # fmt: skip
            self.armed = True
        return True

    def _nothing_sent(self, why: str) -> bool:
        self.res.status, self.res.message = "failed", why + ". No change was sent."
        return False

    async def _send_units(self, s: DeviceSession) -> None:
        spec, res = self.spec, self.res
        total = len(spec.units)
        failed: list[str] = []
        for n, unit in enumerate(spec.units, 1):
            self.progress(n, f"Sending line {n} of {total}")
            res.sent = n
            r = await s.run(unit, confirm=spec.answer_prompts, any_host=True)
            step = self._record(r)
            step.command = unit
            if step.status == "error":
                failed.append(f'"{unit.strip().splitlines()[0][:80]}" (line {n}): {step.messages[-1]}')
                if spec.stop_on_error:
                    break
        if failed:
            res.status = "failed"
            more = f" {len(failed) - 1} more lines were also rejected." if len(failed) > 1 else ""
            res.message = f"The device rejected {failed[0]}.{more}"

    async def _load(self, s: DeviceSession) -> None:
        rule = self.d.restore
        text = "\n".join(self.spec.units) + "\n"
        self.progress(1, "Loading the full config")
        self.res.sent = len(self.spec.units)
        r = await s.run(rule["enter"] + "\n" + text, raw_send=f"{rule['enter']}\n{text}{rule['end']}", timeout=300)
        # Skip the echo of the pasted config. Only what follows it is the device's answer.
        lines = r.output.split("\n")
        last = max((i for i, ln in enumerate(lines) if ln.strip() == "}"), default=-1)
        answer = "\n".join(lines[last + 1:])
        inline = [ln for ln in lines if regex.match(r"\s*(?:terminal:\d+:|syntax error|error:)", ln)]
        r = Result(rule["enter"], answer, errors=inline[:5])
        step = self._record(r)
        if step.status == "error" or not regex.search(rule["expect"], answer, timeout=RE_TIMEOUT):
            step.status = "error"
            self.res.status = "failed"
            self.res.message = "The device did not accept the config: " + ("; ".join(inline[:3]) or answer.strip()[-200:])

    async def _apply(self, s: DeviceSession) -> None:
        res, sf = self.res, self.safety
        await (self._load(s) if self.spec.mode == "load" else self._send_units(s))
        staged = bool(sf.get("staged"))
        if sf.get("preview"):
            r = await s.run(sf["preview"])
            self._record(r, ignore_errors=True)
            res.device_diff = "\n".join(ln for ln in r.output.split("\n") if not regex.match(r"\[edit\]\s*$", ln)).strip()
        if res.status != "ok" and (self.spec.stop_on_error or staged):
            await self._abort(s)
            return
        rejected = res.status != "ok"
        for key in ("check", "commit"):
            if sf.get(key):
                self.progress(res.sent, "Checking the change" if key == "check" else "Committing")
                step = await self._special(s, sf[key])
                if step.status == "error":
                    res.status = "failed"
                    res.message = f'"{self._fmt(sf[key]["command"])}" failed: {"; ".join(step.messages)}'
                    await self._abort(s)
                    return
                if key == "commit":
                    self.armed = True
        await self._leave(s)
        for item in sf.get("commit_exec", []):
            self.committing = True
            step = await self._special(s, item)
            if step.status == "error":
                res.status, res.message = "failed", "Commit failed: " + "; ".join(step.messages)
                await self._abort(s)
                return
        if rejected:
            res.message += " The other lines were sent, because stopping on errors is off."
            if self.timed or sf.get("confirm"):
                # The user chose to keep going past errors, so keep what was accepted.
                status, message = res.status, res.message
                res.status = "ok"
                await s.close()
                await self._verify_and_confirm()
                if res.status == "ok":
                    res.status, res.message = status, message

    async def _abort(self, s: DeviceSession) -> None:
        """A line was rejected. Put the device back if the platform can."""
        res, sf = self.res, self.safety
        if sf.get("abort_config") and s.mode == "config":
            for cmd in sf["abort_config"]:
                await self._special(s, cmd)
            await self._leave(s)
            res.status = "reverted"
            res.message += " The candidate config was discarded. Nothing changed on the device."
            return
        if s.mode == "config":
            await self._leave(s)
        if sf.get("abort"):
            steps = [await self._special(s, cmd) for cmd in sf["abort"]]
            bad = [m for st in steps if st.status == "error" for m in st.messages]
            if bad:
                res.message += " ROLLBACK FAILED: " + "; ".join(bad) + " Check this device by hand."
            else:
                res.status = "reverted"
                res.message += " The device was rolled back to how it was before."
        elif sf.get("abort_waits"):
            res.pending_revert = True
            res.message += (f" The change was not confirmed, so the device returns to its earlier config by itself "
                            f"within {self.spec.revert_minutes} min.")  # fmt: skip
        elif res.sent > 1:
            res.message += " The lines before it were applied and are still active. This platform has no rollback."

    async def _interrupted(self, s: DeviceSession, exc: PatinaError) -> None:
        res = self.res
        if not res.sent:
            res.status, res.message = "failed", f"{exc} No change was sent."
            if self.armed and isinstance(exc, CommandError) and self.safety.get("abort"):
                res.message += " The safety net was left on the device and can be ignored."
            return
        res.status = "unknown"
        res.message = f"Stopped at line {res.sent} of {len(self.spec.units)}: {exc}"
        if self.committing:
            res.message += " The session ended during the commit, so the change may or may not be active."
        elif self.safety.get("staged") and not (self.armed and self.timed):
            res.message += " Nothing had been committed, so the running config should be unchanged."
        elif self.timed and self.armed:
            res.pending_revert = True
            res.message += f" The device should undo the change by itself within {self.spec.revert_minutes} min."
        elif self.spec.mode != "exec":
            res.message += " Some lines may be active. Check this device."
        if isinstance(exc, CommandError) and s.mode == "config" and self.safety.get("abort_config"):
            try:
                for cmd in self.safety["abort_config"]:
                    await self._special(s, cmd)
                await self._leave(s)
                res.status = "reverted"
            except PatinaError:
                pass

    async def _verify_and_confirm(self) -> None:
        """Log in again. Only then is it safe to tell the device to keep the change."""
        res, sf = self.res, self.safety
        self.progress(res.sent, "Logging in again to prove the device is still reachable")
        s, last = None, None
        for delay in (*RETRY_DELAYS, None):
            try:
                s = await self.open()
                break
            except PatinaError as exc:
                last = exc
                if delay is not None:
                    await asyncio.sleep(delay)
        if s is None:
            res.status = "unknown"
            res.message = f"The change was sent, but Patina can no longer log in: {last}"
            if self.timed:
                res.pending_revert = True
                res.message += (f" It was not confirmed, so the device should undo it by itself within "
                                f"{self.spec.revert_minutes} min.")  # fmt: skip
            else:
                res.message += " This platform does not undo changes by itself. Use console or out-of-band access."
            return
        if self._expired():
            await s.close()
            res.status = "reverted"
            res.message = (f"The change took longer than the {self.spec.revert_minutes} min safety timer, so the device "
                           "undid it before it could be confirmed. Use a longer timer or fewer lines.")  # fmt: skip
            return
        try:
            if sf.get("confirm_config"):
                self._record(await s.enter_config())
                steps = [await self._special(s, c) for c in sf["confirm_config"]]
                await self._leave(s)
            else:
                steps = [await self._special(s, c) for c in sf.get("confirm", [])]
            bad = [m for st in steps if st.status == "error" for m in st.messages]
            if bad and self.timed:
                res.status = "unknown"
                res.pending_revert = True
                res.message = ("The change was applied, but confirming it failed, so the device may undo it: "
                               + "; ".join(bad))  # fmt: skip
                return
            if self.spec.save and res.status == "ok":
                await self._save(s)
        except (SessionLost, DeviceTimeout, CommandError) as exc:
            res.status = "unknown"
            res.message = f"The change was applied, but the session failed before it was finished: {exc}"
        finally:
            await s.close()

    async def _save(self, s: DeviceSession) -> None:
        if not self.d.data.get("save"):
            return
        self.progress(self.res.sent, "Saving to the startup config")
        step = await self._special(s, self.d.save)
        self.res.saved = step.status != "error"
        if not self.res.saved:
            self.res.status = "failed"
            self.res.message = ("The change is active, but saving it to the startup config failed: "
                                + "; ".join(step.messages))  # fmt: skip


async def apply_change(open_session: OpenSession, spec: ChangeSpec, driver: Driver, running: str,
                       progress: Callable[[int, str], None] = lambda n, t: None) -> ChangeResult:  # fmt: skip
    return await _Change(open_session, spec, driver, running, progress).run()
