"""Looks for new releases, and gets one ready. scripts/launch.py swaps the program while it is stopped.

Only the address below is ever asked, and nothing about this installation is sent.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import tomllib
from pathlib import Path

import httpx

from . import __version__
from .core import Core
from .errors import PatinaError
from .jobs import SYSTEM, JobEngine

log = logging.getLogger("patina.updates")
ROOT = Path(__file__).resolve().parent.parent
REPO = "https://github.com/Calebburridge/Patina"
LATEST = "https://api.github.com/repos/Calebburridge/Patina/releases/latest"
DAY, RETRY = 86400, 3600
RESTART = 75  # The exit code that asks the launcher to start Patina again.


class UpdateError(PatinaError):
    pass


_helpers: set[subprocess.Popen] = set()  # Git and pip, ended early when Patina stops.


def parse(version: str) -> tuple[int, ...] | None:
    m = re.fullmatch(r"v?(\d{1,6})\.(\d{1,6})\.(\d{1,6})", version, re.ASCII)
    return tuple(int(x) for x in m.groups()) if m else None


def newer(version: str) -> bool:
    a, b = parse(version), parse(__version__)
    return bool(a and b and a > b)


def runtime() -> Path | None:
    """The launcher's folder, or None when Patina was started some other way."""
    return Path(os.environ["PATINA_HOME"]) / "runtime" if os.environ.get("PATINA_LAUNCHER") and os.environ.get("PATINA_HOME") else None


def run(*cmd: str | Path, timeout: float = 60) -> str:
    env = {**os.environ, "GIT_TERMINAL_PROMPT": "0", "GCM_INTERACTIVE": "never", "LC_ALL": "C"}
    flags = subprocess.CREATE_NO_WINDOW if sys.platform == "win32" else 0
    try:
        p = subprocess.Popen([str(c) for c in cmd], cwd=ROOT, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,  # noqa: S603
                             stderr=subprocess.PIPE, creationflags=flags)  # fmt: skip
    except FileNotFoundError:
        raise UpdateError(f"{cmd[0]} is not installed, or not on the PATH.") from None
    _helpers.add(p)
    try:
        stdout, stderr = p.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        p.kill()
        raise UpdateError(f"{Path(cmd[0]).name} did not finish within {timeout:.0f} seconds.") from None
    finally:
        _helpers.discard(p)
    out = stdout.decode("utf-8", "replace")
    if p.returncode:
        said = (stderr.decode("utf-8", "replace").strip() or out.strip()).splitlines()
        raise UpdateError(" ".join(said[-3:])[:500] or f"{Path(cmd[0]).name} failed.")
    return out.strip()


def git(*args: str, timeout: float = 60) -> str:
    return run("git", "-c", f"core.hooksPath={os.devnull}", *args, timeout=timeout)


def obstacle(demo: bool) -> str:
    """Why this copy cannot update itself, or nothing."""
    if demo:
        return "A demo does not update itself. Stop it, and update with git pull."
    if not runtime():
        return "Patina was not started with patina.cmd or patina.sh, so it cannot restart itself."
    if not (ROOT / ".git").exists():
        return "This copy was not made with git clone, so there is nothing to update from. Download the new release instead."
    try:
        for folder in (ROOT, ROOT / "patina"):
            with tempfile.TemporaryFile(dir=folder):
                pass
    except OSError:
        return f"This account may not change files in {ROOT}. Move Patina to a folder of your own, such as your home folder."
    try:
        if git("status", "--porcelain", "--untracked-files=no"):
            return f"Files in {ROOT} were changed by hand. Undo or commit those changes first."
    except UpdateError as exc:
        return str(exc)
    return ""


class Updater:
    def __init__(self, core: Core, jobs: JobEngine):
        self.core, self.jobs = core, jobs
        self.phase = ""  # "", "downloading", "preparing" or "restarting"
        self.error = ""
        self.check_error = ""
        self.restart = None  # Set by the command line. Stops the server and starts it again.
        self.task: asyncio.Task | None = None
        self.loop_task: asyncio.Task | None = None

    # -- looking ------------------------------------------------------------------------------

    def start(self) -> None:
        self.loop_task = asyncio.ensure_future(self._loop())

    def stop(self) -> None:
        for t in (self.loop_task, self.task):
            if t:
                t.cancel()
        for p in list(_helpers):
            p.kill()

    async def _loop(self) -> None:
        await asyncio.sleep(60)
        while True:
            try:
                if self.due():
                    await self.check()
            except UpdateError as exc:
                log.warning("could not check for updates: %s", exc)
            except Exception:
                log.exception("the update check failed")
            await asyncio.sleep(300)

    def due(self) -> bool:
        db = self.core.db
        if self.core.demo or not db.setting("update_check") or not db.val("SELECT COUNT(*) FROM users"):
            return False
        since = time.time() - (db.setting("_update_tried_at") or 0)
        return since < 0 or since >= (RETRY if self.check_error else DAY)

    async def check(self) -> None:
        db = self.core.db
        db.set_setting("_update_tried_at", time.time())
        try:
            async with httpx.AsyncClient(timeout=20, follow_redirects=False) as c:
                r = await c.get(LATEST, headers={"User-Agent": "Patina", "Accept": "application/vnd.github+json"})
            if r.status_code in (403, 429):
                raise UpdateError("GitHub is limiting requests from this address. Try again in an hour.")
            if r.status_code != 200:
                raise UpdateError(f"GitHub answered with error {r.status_code}.")
            d = r.json()
            tag = d.get("tag_name") if isinstance(d, dict) else None
            if not isinstance(tag, str) or not parse(tag):
                raise UpdateError("GitHub's answer did not name a release.")
        except (httpx.HTTPError, ValueError) as exc:
            self.check_error = f"GitHub could not be reached ({type(exc).__name__}). Behind a proxy, set HTTPS_PROXY before starting Patina."
            raise UpdateError(self.check_error) from None
        except UpdateError as exc:
            self.check_error = str(exc)
            raise
        self.check_error = ""
        found = {"version": tag.removeprefix("v"), "notes": str(d.get("body") or "")[:8000], "published_at": str(d.get("published_at") or "")[:40]}
        db.set_setting("_update_latest", found)
        db.set_setting("_update_checked_at", time.time())

    def available(self) -> dict | None:
        found = self.core.db.setting("_update_latest")
        return {**found, "url": f"{REPO}/releases/tag/v{found['version']}"} if found and newer(found["version"]) else None

    async def status(self) -> dict:
        db = self.core.db
        new = self.available()
        return {"current": __version__, "available": new, "checked_at": db.setting("_update_checked_at"), "check_error": self.check_error,
                "enabled": db.setting("update_check"), "phase": self.phase, "error": self.error, "last": db.setting("_update_last"),
                "obstacle": await asyncio.to_thread(obstacle, self.core.demo) if new and not self.phase else "",
                "active_jobs": len(self.jobs.tasks)}  # fmt: skip

    # -- installing ---------------------------------------------------------------------------

    async def install(self, version: str, user: dict) -> None:
        """Checks what can be checked now, then goes on in the background."""
        new = self.available()
        if self.phase:
            raise UpdateError("An update is already running.")
        if not new or new["version"] != version:
            raise UpdateError("That is no longer the newest release. Check again.")
        self._idle()
        self.phase, self.error = "downloading", ""
        try:
            if why := await asyncio.to_thread(obstacle, self.core.demo):
                raise UpdateError(why)
        except BaseException:
            self.phase = ""
            raise
        self.core.db.audit(user["username"], "update.start", f"{__version__} to {version}", ip=user["ip"])
        self.task = asyncio.ensure_future(self._install(version, user["username"]))

    def _idle(self) -> None:
        if self.jobs.tasks:
            raise UpdateError("A job is running. Wait until it is done, or cancel it, and update then.")

    async def _install(self, version: str, username: str) -> None:
        try:
            work = await asyncio.to_thread(self._fetch, version)
            self.phase = "preparing"
            await asyncio.to_thread(self._prepare, work["to"])
            self._idle()  # A schedule may have started one in the meantime. Nothing awaits between here and the restart.
            path = runtime() / "update.json"
            path.write_text(json.dumps({**work, "by": username}), encoding="utf-8")
            self.phase = "restarting"
            self.restart()
        except Exception as exc:
            if not isinstance(exc, (UpdateError, OSError)):
                log.exception("the update failed")
            self.phase, self.error = "", str(exc) or type(exc).__name__
            self.core.db.audit(username, "update.failed", f"{__version__} to {version}", detail=self.error)

    def _fetch(self, version: str) -> dict:
        git("fetch", "--quiet", "--no-tags", REPO, f"refs/tags/v{version}", timeout=300)
        to, head = git("rev-parse", "FETCH_HEAD^{commit}"), git("rev-parse", "HEAD")
        said = re.search(r'__version__ = "([^"]+)"', git("show", f"{to}:patina/__init__.py"))
        if not said or said[1] != version:
            raise UpdateError("The download does not match its version number, so it was not installed.")
        need = re.match(r">=(\d+)\.(\d+)", tomllib.loads(git("show", f"{to}:pyproject.toml"))["project"]["requires-python"])
        if need and sys.version_info[:2] < (int(need[1]), int(need[2])):
            raise UpdateError(f"Patina {version} needs Python {need[1]}.{need[2]} or later. Install that first.")
        try:
            git("merge-base", "--is-ancestor", head, to)
        except UpdateError:
            raise UpdateError(f"The copy in {ROOT} has changes of its own that release {version} does not have. Update it with git instead.") from None
        return {"from": head, "to": to, "version": version, "old": __version__, "db": str(self.core.db.path)}

    def _prepare(self, commit: str) -> None:
        """Downloads the packages while the old version still runs, so that a bad connection costs nothing."""
        folder = runtime()
        folder.mkdir(parents=True, exist_ok=True)
        req = folder / "update-requirements.txt"
        try:
            req.write_text(git("show", f"{commit}:requirements.txt") + "\n", encoding="utf-8", newline="\n")
            run(os.environ["PATINA_LAUNCHER"], ROOT / "scripts" / "launch.py", "prepare", req, timeout=900)
        finally:
            req.unlink(missing_ok=True)

    # -- afterwards ---------------------------------------------------------------------------

    def started(self) -> None:
        """The server is up. Tells the launcher so, and writes down how the last update went."""
        folder = runtime()
        if not folder or self.core.demo:
            return
        for name in ("update.json", "update-failed.json"):
            path = folder / name
            if not path.exists():
                continue
            with contextlib.suppress(OSError, ValueError, KeyError):
                d = json.loads(path.read_text(encoding="utf-8"))
                if Path(d["db"]) != self.core.db.path:
                    continue
                bad = str(d.get("error") or "")
                if not bad and d["version"] != __version__:
                    bad = "Patina was started without its start script, so the update was not installed."
                self.core.db.set_setting("_update_last", {"at": time.time(), "from": d["old"], "to": d["version"], "error": bad})
                self.core.db.audit(str(d.get("by") or SYSTEM), "update.failed" if bad else "update.done", f"{d['old']} to {d['version']}", detail=bad)
                if not bad:
                    self._tidy(folder)
            path.unlink(missing_ok=True)

    def _tidy(self, folder: Path) -> None:
        """The new version runs, so what was kept for going back can go."""
        self.core.db.path.with_name("before-update.db").unlink(missing_ok=True)
        if (folder.parent / "demo" / "patina.pid").exists():
            return  # It may still use the old packages.
        for env in folder.glob("venv*"):
            if env.resolve() != Path(sys.prefix).resolve():
                (env / "patina.stamp").unlink(missing_ok=True)  # First, so that half a folder is never used.
                shutil.rmtree(env, ignore_errors=True)
