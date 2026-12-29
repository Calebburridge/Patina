"""Runs schedules, retention and the optional syslog trigger."""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import time

import regex

from . import cron
from .core import Core
from .driver import RE_TIMEOUT
from .jobs import SYSTEM, JobEngine

log = logging.getLogger("patina.scheduler")


class Scheduler:
    def __init__(self, core: Core, jobs: JobEngine):
        self.core, self.jobs = core, jobs
        self.task: asyncio.Task | None = None
        self.syslog = SyslogTrigger(core, jobs)
        self._pruned = 0.0

    async def start(self) -> None:
        for s in self.core.db.all("SELECT * FROM schedules WHERE enabled=1"):
            if s["next_run"] is None:
                self.plan(s["id"], s["cron"])
            # A next_run in the past stays as it is, so a run missed while Patina was off happens once, now.
        self.task = asyncio.ensure_future(self._loop())
        await self.syslog.apply()

    async def stop(self) -> None:
        if self.task:
            self.task.cancel()
        self.syslog.close()

    def plan(self, schedule_id: int, expr: str) -> None:
        self.core.db.update("schedules", schedule_id, next_run=cron.next_run(expr, time.time()))

    async def _loop(self) -> None:
        while True:
            try:
                self.tick()
                if time.time() - self._pruned > 3600:
                    self._pruned = time.time()
                    n = await asyncio.to_thread(self.core.prune)
                    if n:
                        log.info("retention removed %d old versions", n)
            except Exception:
                log.exception("scheduler tick failed")
            await asyncio.sleep(2)

    def tick(self) -> None:
        now = time.time()
        for s in self.core.db.all("SELECT * FROM schedules WHERE enabled=1 AND next_run <= ?", now):
            self.plan(s["id"], s["cron"])
            busy = s["last_job_id"] in self.jobs.tasks
            ids = [] if busy else self.core.select(json.loads(s["target"]))
            if busy:
                self.core.db.audit(SYSTEM, "schedule.skipped", s["name"], detail="The previous run is still going.")
                continue
            if not ids:
                self.core.db.update("schedules", s["id"], last_run=now)
                continue
            jid = self.jobs.backup(ids, SYSTEM, f"Schedule: {s['name']}", "scheduled")
            self.core.db.update("schedules", s["id"], last_run=now, last_job_id=jid)


class SyslogTrigger(asyncio.DatagramProtocol):
    """Backs a device up shortly after it logs a config change. Off by default."""

    def __init__(self, core: Core, jobs: JobEngine):
        self.core, self.jobs = core, jobs
        self.transport: asyncio.DatagramTransport | None = None
        self.due: dict[int, asyncio.TimerHandle] = {}
        self.error = ""
        self.received = 0

    async def apply(self) -> None:
        self.close()
        self.error = ""
        s = self.core.db.settings()
        if not s["syslog_enabled"]:
            return
        try:
            self.transport, _ = await asyncio.get_running_loop().create_datagram_endpoint(
                lambda: self, local_addr=(s["syslog_bind"], int(s["syslog_port"])))
        except OSError as exc:
            self.error = f"Cannot listen on {s['syslog_bind']}:{s['syslog_port']} for syslog: {exc.strerror or exc}"
            log.warning(self.error)

    def close(self) -> None:
        if self.transport:
            self.transport.close()
            self.transport = None
        for h in self.due.values():
            h.cancel()
        self.due.clear()

    def datagram_received(self, data: bytes, addr) -> None:
        with contextlib.suppress(Exception):
            self._handle(data[:2048].decode("utf-8", "replace"), addr[0])

    def _handle(self, text: str, source: str) -> None:
        self.received += 1
        rows = self.core.db.all("SELECT id, name, hostname, platform FROM devices WHERE enabled=1 AND host=?", source)
        if not rows:
            # Relayed messages carry the device name instead of its address.
            words = set(regex.findall(r"[\w.\-]+", text)[:12])
            rows = [r for r in self.core.db.all("SELECT id, name, hostname, platform FROM devices WHERE enabled=1")
                    if r["hostname"] and r["hostname"] in words]  # fmt: skip
        for r in rows[:1]:
            pattern = self.core.driver(r["platform"]).syslog_change
            if pattern and regex.search(pattern, text, timeout=RE_TIMEOUT) and not self.jobs.locks[r["id"]].locked():
                if r["id"] in self.due:
                    return  # Restarting the timer would let a chatty device put its backup off for ever.
                delay = float(self.core.db.setting("syslog_delay"))
                self.due[r["id"]] = asyncio.get_running_loop().call_later(delay, self._fire, r["id"], r["name"])

    def _fire(self, device_id: int, name: str) -> None:
        self.due.pop(device_id, None)
        with contextlib.suppress(ValueError):
            self.jobs.backup([device_id], SYSTEM, f"Syslog: {name} reported a change", "syslog")
