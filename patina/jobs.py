"""Bulk jobs: many devices at once, with one hung device never holding up the rest."""

from __future__ import annotations

import asyncio
import json
import logging
import time
from collections import defaultdict

from . import compliance, diffing, ops, restore, textproc
from .alerts import Alerts
from .core import Core
from .driver import DriverError
from .errors import DeviceTimeout, PatinaError

log = logging.getLogger("patina.jobs")

DONE = ("ok", "failed", "reverted", "unknown", "skipped", "cancelled", "interrupted")
BAD = ("failed", "reverted", "unknown", "skipped", "interrupted")
SYSTEM = "system"


class JobEngine:
    def __init__(self, core: Core, alerts: Alerts):
        self.core, self.alerts = core, alerts
        self.db = core.db
        self.tasks: dict[int, asyncio.Task] = {}
        self.cancelled: set[int] = set()
        self.resume_events: dict[int, asyncio.Event] = {}
        self.locks: defaultdict[int, asyncio.Lock] = defaultdict(asyncio.Lock)
        self.events: defaultdict[int, defaultdict[str, list]] = defaultdict(lambda: defaultdict(list))
        self.stopping = False

    # -- life cycle -------------------------------------------------------------------------

    def recover(self) -> int:
        """Patina stopped while jobs were running. Say exactly what is known, and what is not."""
        jobs = self.db.all("SELECT * FROM jobs WHERE status IN ('queued','running','paused')")
        for j in jobs:
            with self.db.tx():
                for jd in self.db.all("SELECT * FROM job_devices WHERE job_id=? AND status='running'", j["id"]):
                    if j["type"] == "backup" or jd["sent"] == 0:
                        status, msg = "interrupted", "Patina stopped before this finished. Nothing was changed on the device."
                        if j["type"] == "backup":
                            msg = "Patina stopped during this backup. The partial capture was discarded."
                    else:
                        status = "unknown"
                        msg = (f"Patina stopped after sending line {jd['sent']} of {jd['total']}. Check this device. "
                               "If the platform has a timed rollback, it will undo an unconfirmed change.")  # fmt: skip
                    self.db.update("job_devices", jd["id"], status=status, message=msg, stage="", finished_at=time.time())
                self.db.run("UPDATE job_devices SET status='cancelled', message='Never started: Patina stopped first.' "
                            "WHERE job_id=? AND status='pending'", j["id"])  # fmt: skip
                self.db.update("jobs", j["id"], status="interrupted", finished_at=time.time(),
                               message="Patina stopped while this job was running.")  # fmt: skip
                self.db.audit(SYSTEM, "job.interrupted", j["title"], job_id=j["id"])
        return len(jobs)

    async def shutdown(self) -> None:
        self.stopping = True
        for jid in list(self.tasks):
            self.cancel(jid)
        if self.tasks:
            await asyncio.wait(list(self.tasks.values()), timeout=20)
        for t in list(self.tasks.values()):
            t.cancel()

    def create(self, type_: str, title: str, device_ids: list[int], user: str, options: dict | None = None,
               payloads: dict[int, dict] | None = None, batches: dict[int, int] | None = None) -> int:  # fmt: skip
        options = options or {}
        if not device_ids:
            raise ValueError("No enabled devices match, so there is nothing to do.")
        marks = {r["id"]: r["name"] for r in self.db.all("SELECT id, name FROM devices")}
        with self.db.tx():
            jid = self.db.insert("jobs", type=type_, title=title, status="queued", created_by=user, created_at=time.time(),
                                 options=json.dumps(options))  # fmt: skip
            for did in device_ids:
                p = (payloads or {}).get(did)
                self.db.insert("job_devices", job_id=jid, device_id=did, device_name=marks[did],
                               batch=(batches or {}).get(did, 0), total=len(p["units"]) if p else 0,
                               payload=self.core.vault.seal_text(json.dumps(p), "payload") if p else None)  # fmt: skip
        t = asyncio.ensure_future(self._run(jid))
        self.tasks[jid] = t
        t.add_done_callback(lambda _: self.tasks.pop(jid, None))
        return jid

    def backup(self, device_ids: list[int], user: str, title: str = "", origin: str = "manual") -> int:
        n = len(device_ids)
        name = self.db.val("SELECT name FROM devices WHERE id=?", device_ids[0]) if n == 1 else f"{n} devices"
        return self.create("backup", title or f"Back up {name}", device_ids, user, {"origin": origin})

    def cancel(self, job_id: int) -> bool:
        if job_id not in self.tasks:
            return False
        self.cancelled.add(job_id)
        ev = self.resume_events.get(job_id)
        if ev:
            ev.set()
        return True

    def resume(self, job_id: int) -> bool:
        ev = self.resume_events.get(job_id)
        if ev:
            ev.set()
        return bool(ev)

    async def wait(self, job_id: int) -> None:
        t = self.tasks.get(job_id)
        if t:
            await asyncio.wait([t])

    # -- running ----------------------------------------------------------------------------

    async def _run(self, jid: int) -> None:
        job = self.db.one("SELECT * FROM jobs WHERE id=?", jid)
        assert job
        opts = json.loads(job["options"])
        self.db.update("jobs", jid, status="running", started_at=time.time())
        message = ""
        try:
            rows = self.db.all("SELECT * FROM job_devices WHERE job_id=? ORDER BY batch, id", jid)
            batches: dict[int, list[dict]] = {}
            for r in rows:
                batches.setdefault(r["batch"], []).append(r)
            limit = asyncio.Semaphore(max(1, int(opts.get("parallel") or self.db.setting("concurrency"))))
            stop_after = opts.get("stop_after") if job["type"] != "backup" else None
            for n, (number, members) in enumerate(batches.items()):
                if jid in self.cancelled:
                    break
                failures = self._failures(jid)
                if stop_after and failures >= stop_after:
                    message = f"Stopped: {failures} device(s) failed, which reached the limit of {stop_after}."
                    break
                if n == 1 and opts.get("canary") and opts.get("pause_after_canary"):
                    await self._pause(jid)
                    if jid in self.cancelled:
                        break
                await asyncio.gather(*(self._one(job, opts, r, limit, stop_after) for r in members))
                failures = self._failures(jid)
                if number == 0 and opts.get("canary") and failures and len(batches) > 1:
                    message = f"Stopped after the canary group: {failures} of {len(members)} canary device(s) failed."
                    break
            if stop_after and not message and self._failures(jid) >= stop_after and self._pending(jid):
                message = f"Stopped: {self._failures(jid)} device(s) failed, which reached the limit of {stop_after}."
        except Exception:
            log.exception("job %s crashed", jid)
            message = "Patina hit an internal error. See the server log."
        await self._finish(job, message)

    def _failures(self, jid: int) -> int:
        return self.db.val("SELECT COUNT(*) FROM job_devices WHERE job_id=? AND status IN "
                           "('failed','reverted','unknown','skipped')", jid)  # fmt: skip

    def _pending(self, jid: int) -> int:
        return self.db.val("SELECT COUNT(*) FROM job_devices WHERE job_id=? AND status='pending'", jid)

    async def _pause(self, jid: int) -> None:
        ev = self.resume_events[jid] = asyncio.Event()
        self.db.update("jobs", jid, status="paused", message="The canary group is done. Review it, then continue or cancel.")
        await ev.wait()
        self.resume_events.pop(jid, None)
        self.db.update("jobs", jid, status="running", message="")

    async def _finish(self, job: dict, message: str) -> None:
        jid = job["id"]
        cancelled = jid in self.cancelled
        self.cancelled.discard(jid)
        why = "Cancelled before it started." if cancelled else "Not started, because the job stopped."
        self.db.run("UPDATE job_devices SET status='cancelled', message=? WHERE job_id=? AND status='pending'", why, jid)
        c = defaultdict(int, {r["status"]: r["n"] for r in self.db.all(
            "SELECT status, COUNT(*) n FROM job_devices WHERE job_id=? GROUP BY status", jid)})  # fmt: skip
        bad = sum(c[s] for s in BAD)
        status = ("cancelled" if cancelled else "stopped" if c["cancelled"] else "failed" if bad and not c["ok"]
                  else "partial" if bad else "ok")  # fmt: skip
        self.db.update("jobs", jid, status=status, finished_at=time.time(), message=message)
        self.db.audit(job["created_by"], f"{job['type']}.finished", job["title"], job_id=jid,
                      detail={"result": status, "ok": c["ok"], "not_ok": bad, "not_started": c["cancelled"]})  # fmt: skip
        ev = self.events.pop(jid, None)
        if ev:
            self._alert(job, ev)

    def _alert(self, job: dict, ev: dict[str, list]) -> None:
        """One alert per kind of event for the whole job, however many devices are involved."""
        path = f"/#/jobs/{job['id']}"
        for name, items in ev.items():
            devices = [i[0] for i in items]
            n = len(items)
            who = devices[0] if n == 1 else f"{n} devices"
            title = {
                "config_changed": f"Config changed outside Patina on {who}",
                "backup_failed": f"Backup failed on {who}",
                "push_failed": f"{job['title']}: {n} device(s) did not succeed",
                "compliance_failed": f"New compliance failure on {who}",
                "host_key_changed": f"SSH HOST KEY CHANGED on {who}",
                "unsaved_config": f"Running config not saved on {who}",
            }[name]
            lines: list[str] = []
            for dev, text in items[:20]:
                lines += [f"{dev}: {text.splitlines()[0]}" if text else dev, *text.splitlines()[1:]]
            if n > 20:
                lines.append(f"... and {n - 20} more")
            self.alerts.send(name, title, lines, path, devices)

    async def _one(self, job: dict, opts: dict, jd: dict, limit: asyncio.Semaphore, stop_after: int | None) -> None:
        jid = job["id"]
        async with limit:
            if jid in self.cancelled or (stop_after and self._failures(jid) >= stop_after):
                return
            self.db.update("job_devices", jd["id"], status="running", started_at=time.time(), stage="Waiting for its turn")
            result: dict = {}
            sent = "The change may be active on the device, or only part of it. Check this device."
            hard = float(self.db.setting("device_timeout"))
            lock = self.locks[jd["device_id"]]
            try:
                async with lock:
                    if job["type"] == "backup":
                        work = asyncio.ensure_future(self._backup(job, opts, jd))
                        waiter = asyncio.ensure_future(self._until_cancelled(jid))
                        done, _ = await asyncio.wait({work, waiter}, timeout=hard, return_when=asyncio.FIRST_COMPLETED)
                        waiter.cancel()
                        if work not in done:
                            work.cancel()
                            await asyncio.wait([work], timeout=5)
                            if jid in self.cancelled:
                                result = {"status": "cancelled", "message": "Cancelled. The partial capture was discarded."}
                            else:
                                raise DeviceTimeout(f"{jd['device_name']} did not finish within {hard:g} s.",
                                                    "Raise the device time limit under Settings if it is just slow.")  # fmt: skip
                        else:
                            result = work.result()
                    else:
                        # A change is never cut off half way by Cancel. The hard limit is only a last resort.
                        result = await asyncio.wait_for(self._change(job, opts, jd), max(hard, 1800))
            except (TimeoutError, asyncio.TimeoutError):
                result = {"status": "unknown", "message": f"The change ran past its time limit. {sent}"}
            except PatinaError as exc:
                result = {"status": "failed", "message": str(exc), "kind": exc.kind}
            except (DriverError, KeyError) as exc:
                result = {"status": "failed", "message": str(exc).strip("'"), "kind": "setup"}
            except Exception as exc:
                log.exception("device %s in job %s failed", jd["device_name"], jid)
                started = job["type"] != "backup" and self.db.val("SELECT sent FROM job_devices WHERE id=?", jd["id"])
                result = {"status": "unknown" if started else "failed", "kind": "internal",
                          "message": f"Internal error: {type(exc).__name__}. See the server log." + (f" {sent}" if started else "")}  # fmt: skip
            self._record(job, jd, result)

    async def _until_cancelled(self, jid: int) -> None:
        while jid not in self.cancelled:
            await asyncio.sleep(0.25)

    def _record(self, job: dict, jd: dict, result: dict) -> None:
        status, message = result["status"], result.get("message", "")
        now = time.time()
        fields = {"status": status, "message": message, "stage": "", "finished_at": now, "error_kind": result.get("kind", "")}
        fields.update({k: result[k] for k in ("pre_id", "post_id") if result.get(k)})
        self.db.update("job_devices", jd["id"], **fields)
        if status in ("ok", "cancelled"):
            return
        ev = self.events[job["id"]]
        kind = result.get("kind", "")
        if job["type"] == "backup" or kind in ("auth", "connect", "host_key", "timeout", "algorithm", "policy", "capture"):
            self.db.update("devices", jd["device_id"], status="failed", last_attempt=now, last_error=message, error_kind=kind)
        if kind == "host_key":
            ev["host_key_changed"].append((jd["device_name"], message))
        if job["type"] == "backup":
            ev["backup_failed"].append((jd["device_name"], message))
        else:
            ev["push_failed"].append((jd["device_name"], f"{status}: {message}"))

    def _stage(self, jd: dict, text: str, sent: int | None = None) -> None:
        if sent is None:
            self.db.update("job_devices", jd["id"], stage=text)
        else:
            self.db.update("job_devices", jd["id"], stage=text, sent=sent)

    # -- backup -----------------------------------------------------------------------------

    async def _capture(self, d: dict, origin: str, job: dict, *, quick: bool = False) -> dict:
        prev = self.db.val("SELECT lines FROM configs WHERE id=?", d["running_id"]) if d["running_id"] else 0
        async with self.core.session(d) as s:
            cap = await ops.capture(s, prev or 0, with_facts=not quick)
            legacy = bool(s.io and s.io.used_legacy) or self.core.target(d).allow_legacy
        res = await asyncio.to_thread(self.core.store_capture, d, cap, origin, job["id"], legacy)
        res["notes"], res["running"] = cap.notes, cap.running
        ev = self.events[job["id"]]
        if res["changed"] and res["cause"] == "external":
            drv = self.core.driver(d["platform"])

            def text(cid: int) -> str:
                return self.core.normalized(d["platform"], self.core.masked(cid))

            body = await asyncio.to_thread(lambda: diffing.unified(text(res["previous_id"]), text(res["id"]), 40))
            who = self._who(cap.running)
            ev["config_changed"].append((d["name"], f"+{res['added']} -{res['removed']} lines{who} ({drv.label})\n{body}"))
        if res["newly_unsaved"] and origin not in ("push", "restore"):
            ev["unsaved_config"].append((d["name"], "The running config differs from the startup config."))
        if res["changed"] or res["cause"] == "first":
            for rule in await asyncio.to_thread(compliance.check_device, self.core, d["id"]):
                ev["compliance_failed"].append((d["name"], f"{rule['name']} ({rule['severity']})"))
        return res

    @staticmethod
    def _who(text: str) -> str:
        import re

        m = re.search(r"(?m)^(?:! Last configuration change at .* by|## Last commit: .* by) (\S+)", text)
        return f", last edited by {m[1]}" if m else ""

    async def _backup(self, job: dict, opts: dict, jd: dict) -> dict:
        d = self.core.device(jd["device_id"])
        self._stage(jd, "Reading the config")
        res = await self._capture(d, opts.get("origin", "manual"), job)
        msg = (f"Changed: +{res['added']} -{res['removed']} lines" if res["changed"]
               else "First backup" if res["cause"] == "first" else "No change")  # fmt: skip
        if res["unsaved"]:
            msg += ". Running and startup config differ"
        if res["notes"]:
            msg += ". " + " ".join(res["notes"])
        return {"status": "ok", "message": msg, "pre_id": res["previous_id"], "post_id": res["id"]}

    # -- push and restore ---------------------------------------------------------------------

    async def _change(self, job: dict, opts: dict, jd: dict) -> dict:
        core = self.core
        d = core.device(jd["device_id"])
        drv = core.driver(d["platform"])
        payload = json.loads(core.vault.unseal_text(jd["payload"], "payload"))
        units, mode = payload["units"], payload["mode"]
        origin = "restore" if job["type"] == "restore" else "push"
        out: dict = {}
        read_only = mode == "exec" and ops.is_read_only(units)
        running = ""
        if not read_only:
            self._stage(jd, "Backing up before the change")
            try:
                pre = await self._capture(d, "pre-change", job, quick=True)
            except PatinaError as exc:
                return {"status": "skipped", "kind": exc.kind,
                        "message": f"Skipped. The backup before the change failed, so nothing was sent. {exc}"}  # fmt: skip
            out["pre_id"], running = pre["id"], pre["running"]
            d = core.device(d["id"])
            if job["type"] == "restore":
                target = core.raw(payload["target_id"])
                if mode != "load" and restore.delta(drv, running, target).lines != units:
                    return {**out, "status": "skipped", "kind": "stale",
                            "message": "Skipped. The device's config changed after the preview, so the approved commands no "
                                       "longer fit. Preview the restore again."}  # fmt: skip
        spec = ops.ChangeSpec(units, mode, bool(opts.get("save")), bool(opts.get("use_safety", True)),
                              int(opts.get("revert_minutes", 5)), bool(opts.get("stop_on_error", True)),
                              bool(opts.get("answer_prompts")), opts.get("name", f"patina-{job['id']}"))  # fmt: skip

        if payload.get("frame") and {**ops.framing(drv, running, spec), "save": 0} != {**payload["frame"], "save": 0}:
            return {**out, "status": "skipped", "kind": "stale",
                    "message": "Skipped. The device's safety net is not what the preview showed, because its config changed "
                               "since then. Preview the change again."}  # fmt: skip

        async def connect():
            s = core.session(d)
            await s.connect()
            return s

        self._stage(jd, "Connecting")
        res = await ops.apply_change(connect, spec, drv, running, lambda n, t: self._stage(jd, t, n))

        def clean(text: str) -> str:
            return core.masker.scrub(drv, text, units)

        message = clean(res.message)
        steps = [[core.masker.mask_line(drv, ln.command) if "\n" not in ln.command else core.masker.mask(drv, ln.command),
                  clean(ln.output), ln.status, [clean(m) for m in ln.messages]] for ln in res.steps]  # fmt: skip
        detail = {"steps": steps, "device_diff": core.masker.mask(drv, res.device_diff), "saved": res.saved,
                  "pending_revert": res.pending_revert, "warnings": res.warnings}  # fmt: skip
        self.db.update("job_devices", jd["id"], sent=res.sent, result=core.vault.seal_text(json.dumps(detail), "result"))
        self.db.audit(job["created_by"], f"{job['type']}.device", d["name"], device_id=d["id"], job_id=job["id"],
                      detail={"result": res.status, "commands": [s[0] for s in steps], "message": message})  # fmt: skip
        out["status"], out["message"] = res.status, message
        if read_only:
            if res.status == "ok":
                out["message"] = f"{len(units)} command(s) run"
            return out

        self._stage(jd, "Backing up after the change")
        try:
            post = await self._capture(d, origin, job, quick=True)
        except PatinaError as exc:
            note = f"The backup after the change failed: {exc}"
            out["message"] = f"{out['message']} {note}".strip()
            if out["status"] == "ok":
                out["status"] = "unknown"
            return out
        out["post_id"] = post["id"]
        if res.status != "ok":
            return out
        if job["type"] == "restore":
            left = self._residue(drv, d, post["running"], core.raw(payload["target_id"]))
            if left:
                return {**out, "status": "failed", "kind": "residue",
                        "message": f"The restore ran, but {left} line(s) still differ from the chosen version. "
                                   "Compare the two to see them."}  # fmt: skip
            out["message"] = "Restored. A new backup matches the chosen version."
        elif not post["changed"] and mode != "exec":
            out["message"] = "Accepted, but the config did not change. It may already have been set."
        else:
            out["message"] = f"+{post.get('added', 0)} -{post.get('removed', 0)} lines" if post["changed"] else "Commands run"
        if res.warnings:
            out["message"] += f". {res.warnings} warning(s) from the device"
        if res.saved:
            out["message"] += ". Saved to startup config"
        elif post["unsaved"]:
            out["message"] += ". Not saved to startup config"
        return out

    def _residue(self, drv, d: dict, now: str, target: str) -> int:
        """Lines that still differ. Order alone does not count, because devices print config in their own order."""
        a, b = self.core.normalized(d["platform"], now), self.core.normalized(d["platform"], target)
        if a == b:
            return 0
        if drv.restore["method"] == "delta":
            return len(restore.delta(drv, now, target).lines)
        return sum(diffing.counts(a, b))


def split(driver, text: str) -> list[str]:
    return textproc.split_units(driver, text)
