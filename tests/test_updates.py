"""Updating from the web page. A folder and a small web server on this computer stand in for GitHub."""

import hashlib
import json
import os
import shutil
import socket
import subprocess
import sys
import sysconfig
import threading
import time
import venv
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import httpx
import pytest
from test_ui import open_page, sign_in

from patina import updates

ROOT = Path(__file__).parent.parent


@pytest.fixture
def github(monkeypatch):
    """Answers like GitHub's release page. Tests change `answer`."""

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            hub.asked.append(dict(self.headers))
            body = json.dumps(hub.answer).encode()
            self.send_response(hub.code)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    hub = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    hub.asked, hub.code = [], 200
    hub.answer = {"tag_name": "v99.0.0", "body": "## New\n<b>Better</b>", "published_at": "2027-01-01T00:00:00Z"}
    hub.url = f"http://127.0.0.1:{hub.server_port}/latest"
    threading.Thread(target=hub.serve_forever, daemon=True).start()
    monkeypatch.setattr(updates, "LATEST", hub.url)
    yield hub
    hub.shutdown()
    hub.server_close()


def test_versions_are_compared_as_numbers(monkeypatch):
    monkeypatch.setattr(updates, "__version__", "1.9.0")
    assert updates.newer("1.10.0") and updates.newer("v2.0.0")
    assert not updates.newer("1.9.0") and not updates.newer("1.8.9")
    for bad in ("", "1.2", "v1.2.3-rc1", "1.2.3; rm", "--upload-pack=x", "1.2.3\n"):
        assert updates.parse(bad) is None, bad


async def test_checking_for_an_update(make_app, github):
    a = await make_app()
    assert (await a.admin.get("/updates")).json()["available"] is None and not github.asked
    r = (await a.admin.post("/updates/check")).json()
    assert r["available"]["version"] == "99.0.0" and r["available"]["url"].endswith("/v99.0.0") and r["checked_at"]
    assert "start" in r["obstacle"], "these tests do not run through the launcher, so it cannot restart itself"
    assert github.asked[0]["User-Agent"] == "Patina" and "Cookie" not in github.asked[0]
    assert (await a.admin.get("/state")).json()["update"] == "99.0.0"
    assert (await a.admin.post("/updates/install", json={"version": "99.0.0"})).status_code == 422
    assert (await a.admin.post("/updates/install", json={"version": "98.0.0"})).status_code == 422

    op = await a.user("operator")
    assert "update" not in (await op.get("/state")).json()
    assert (await op.get("/updates")).status_code == 403
    assert (await op.post("/updates/check")).status_code == 403
    assert (await op.post("/updates/install", json={"version": "99.0.0"})).status_code == 403

    # A failed check says so, and what was found before stays.
    for code, answer, words in ((403, {}, "limiting"), (500, {}, "500"), (200, {"tag_name": "nightly"}, "name a release"), (200, [], "name a release")):
        github.code, github.answer = code, answer
        r = await a.admin.post("/updates/check")
        assert r.status_code == 422 and words in r.json()["detail"], r.text
    r = (await a.admin.get("/updates")).json()
    assert r["check_error"] and r["available"]["version"] == "99.0.0"


async def test_it_looks_once_a_day_and_can_be_turned_off(make_app, github):
    a = await make_app(setup=False)
    up = a.app.state.updates
    assert not up.due(), "nobody has seen the settings yet"
    await a.client().post("/setup", json={"username": "admin", "password": "admin-password-1"})
    assert up.due()
    await up.check()
    assert not up.due()
    a.core.db.set_setting("_update_tried_at", time.time() - 86401)
    assert up.due()
    a.core.db.set_setting("update_check", False)
    assert not up.due()
    a.core.db.set_setting("update_check", True)
    a.core.demo = True
    assert not up.due()
    a.core.demo = False
    github.code = 500
    with pytest.raises(updates.UpdateError):
        await up.check()
    assert not up.due()
    a.core.db.set_setting("_update_tried_at", time.time() - 3601)
    assert up.due(), "a failed check is tried again after an hour"


async def test_no_update_while_a_job_runs(make_app, github, monkeypatch):
    a = await make_app()
    await a.admin.post("/updates/check")
    monkeypatch.setattr(updates, "obstacle", lambda demo: "")
    a.app.state.jobs.tasks[1] = None
    r = await a.admin.post("/updates/install", json={"version": "99.0.0"})
    a.app.state.jobs.tasks.clear()
    assert r.status_code == 422 and "job is running" in r.text


# -- the real program ------------------------------------------------------------------------------


def git(folder, *args):
    who = ("-c", "user.name=Test", "-c", "user.email=test@example.com", "-c", "core.autocrlf=false", "-c", "commit.gpgsign=false", "-c", "tag.gpgsign=false")
    r = subprocess.run(["git", *who, *args], cwd=folder, capture_output=True, text=True, check=False)
    assert r.returncode == 0, r.stderr
    return r.stdout.strip()


def edit(path: Path, old: str, new: str) -> None:
    text = path.read_text(encoding="utf-8")
    assert old in text, (path, old)
    path.write_text(text.replace(old, new, 1), encoding="utf-8", newline="\n")


class Installed:
    """A clone that is started with the start script, as a user would."""

    def __init__(self, tmp, hub):
        self.hub, self.src, self.clone, self.home = hub, tmp / "github", tmp / "Patina", tmp / "home"
        self.src.mkdir()
        for name in ("patina", "scripts"):
            shutil.copytree(ROOT / name, self.src / name, ignore=shutil.ignore_patterns("__pycache__"))
        for name in ("requirements.txt", "pyproject.toml", "patina.cmd", "patina.sh"):
            shutil.copy(ROOT / name, self.src / name)
        edit(self.src / "patina/updates.py", f'REPO = "{updates.REPO}"', f"REPO = {str(self.src)!r}")
        edit(self.src / "patina/updates.py", 'LATEST = "https://api.github.com/repos/Calebburridge/Patina/releases/latest"', f'LATEST = "{hub.url}"')
        git(self.src, "init", "-q", "-b", "main")
        self.release("90.0.0")
        git(tmp, "clone", "-q", str(self.src), str(self.clone))
        # The packages of this test run, so that nothing has to be downloaded.
        text = (self.src / "requirements.txt").read_bytes().replace(b"\r\n", b"\n").strip()
        want = hashlib.sha256(text + sys.version.encode()).hexdigest()
        self.env = self.home / "runtime" / f"venv-{want[:12]}"
        venv.create(self.env)
        site = self.env / ("Lib/site-packages" if sys.platform == "win32" else f"lib/python{sys.version_info[0]}.{sys.version_info[1]}/site-packages")
        (site / "tests.pth").write_text(sysconfig.get_paths()["purelib"])
        (self.env / "patina.stamp").write_text(want)
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            self.port = s.getsockname()[1]
        self.c = httpx.Client(base_url=f"http://127.0.0.1:{self.port}/api", headers={"X-Patina": "1"}, timeout=30)
        self.log = tmp / "log.txt"

    def release(self, version, *edits):
        text = (self.src / "patina/__init__.py").read_text().split('"')
        for f, old, new in (("patina/__init__.py", f'__version__ = "{text[-2]}"', f'__version__ = "{version}"'), *edits):
            edit(self.src / f, old, new)
        git(self.src, "add", "-A")
        git(self.src, "commit", "-q", "-m", version)
        git(self.src, "tag", f"v{version}")
        self.hub.answer = {"tag_name": f"v{version}", "body": "Notes"}

    def launch(self, *args, **kw):
        env = {**os.environ, "PATINA_HOME": str(self.home)}
        for k in ("PATINA_LAUNCHER", "PATINA_CHILD", "PATINA_RESTARTED", "PYTHONPATH"):
            env.pop(k, None)
        return subprocess.Popen([sys.executable, str(self.clone / "scripts/launch.py"), *args], env=env, **kw)

    def start(self):
        self.p = self.launch("start", "--no-browser", "--port", str(self.port), stdout=self.log.open("a"), stderr=subprocess.STDOUT)
        self.until(lambda: self.c.get("/state").status_code == 200)

    def until(self, test, seconds=60):
        end = time.time() + seconds
        while time.time() < end:
            try:
                if test():
                    return
            except httpx.TransportError:
                pass
            time.sleep(0.1)
        raise AssertionError("it took too long:\n" + self.log.read_text())

    def get(self, path):
        r = self.c.get(path)
        assert r.status_code == 200, r.text
        return r.json()

    def post(self, path, **body):
        r = self.c.post(path, json=body)
        assert r.status_code == 200, r.text
        return r.json()

    def update(self, version):
        assert self.post("/updates/check")["available"]["version"] == version
        assert self.get("/updates")["obstacle"] == ""
        before = (self.get("/updates")["last"] or {}).get("at")
        self.post("/updates/install", version=version)

        def done():
            s = self.get("/updates")
            assert not s["error"], s["error"]
            return (s["last"] or {}).get("at") != before

        self.until(done)
        return self.get("/updates")

    def stop(self):
        assert self.launch("stop", stdout=subprocess.DEVNULL).wait(40) == 0
        return self.p.wait(20)


@pytest.fixture
def installed(tmp_path, github):
    i = Installed(tmp_path, github)
    yield i
    if i.p.poll() is None:
        i.stop()


@pytest.mark.xdist_group("updates")
def test_a_real_update_and_one_that_has_to_be_undone(installed):
    i = installed
    i.start()
    i.post("/setup", username="admin", password="admin-password-1")
    i.post("/credentials", name="Lab", username="netops", password="sim-pass")
    i.post("/groups", name="Core switches")
    assert "newest" in i.c.post("/updates/install", json={"version": "91.0.0"}).text

    i.release("91.0.0")
    old_env = i.home / "runtime" / "venv"
    old_env.mkdir()
    s = i.update("91.0.0")
    assert s["current"] == "91.0.0" and s["available"] is None
    assert s["last"]["error"] == "" and (s["last"]["from"], s["last"]["to"]) == ("90.0.0", "91.0.0")
    assert [g["name"] for g in i.get("/groups")] == ["Core switches"], "still signed in, and the data is there"
    assert git(i.clone, "rev-parse", "HEAD") == git(i.src, "rev-parse", "v91.0.0") and git(i.clone, "branch", "--show-current") == "main"
    assert not old_env.exists() and i.env.exists()
    assert not (i.home / "data/before-update.db").exists() and not (i.home / "runtime/update.json").exists()

    # This one converts the database, and then fails to start.
    i.release("92.0.0", ("patina/db.py", "VERSION = 3", "VERSION = 4"), ("patina/db.py", "UPGRADES = {", 'UPGRADES = {4: ["DELETE FROM groups"], '),
              ("patina/app.py", '    app = FastAPI(title="Patina"', '    raise RuntimeError("this release is broken")\n    app = FastAPI(title="Patina"'))  # fmt: skip
    s = i.update("92.0.0")
    assert s["current"] == "91.0.0" and "did not start" in s["last"]["error"]
    assert "this release is broken" in i.log.read_text()
    assert [g["name"] for g in i.get("/groups")] == ["Core switches"], "the database is the one from before"
    assert git(i.clone, "log", "-1", "--format=%s") == "91.0.0" and git(i.clone, "status", "--porcelain") == ""
    assert not (i.home / "data/before-update.db").exists()

    # The copy it went back to can still update. A user who changed files by hand is not overwritten.
    i.release("93.0.0", ("patina/app.py", '    raise RuntimeError("this release is broken")\n', ""))
    edit(i.clone / "patina/errors.py", "Errors that reach", "My errors that reach")
    i.post("/updates/check")
    assert "changed by hand" in i.get("/updates")["obstacle"]
    assert "changed by hand" in i.c.post("/updates/install", json={"version": "93.0.0"}).text
    git(i.clone, "checkout", "-q", "patina/errors.py")
    edit(i.src / "patina/db.py", '4: ["DELETE FROM groups"]', "4: []")
    git(i.src, "commit", "-qam", "93.0.0")
    git(i.src, "tag", "-f", "v93.0.0")
    assert i.update("93.0.0")["current"] == "93.0.0"
    assert [g["name"] for g in i.get("/groups")] == ["Core switches"]

    actions = [r["action"] for r in i.get("/audit?limit=100")["items"] if r["action"].startswith("update.")]
    assert sorted(actions) == ["update.done"] * 2 + ["update.failed"] + ["update.start"] * 3
    assert i.stop() == 0, i.log.read_text()


@pytest.mark.ui
async def test_the_updates_page(make_app, github, browser, monkeypatch):
    a = await make_app()
    p = await open_page(browser, a)
    await sign_in(p)
    await p.see("Overview")
    await p.go("/settings/updates")
    await p.see("Patina has not looked for a newer one yet.")
    await p.click("Check now")
    await p.see("99.0.0 is available.")
    await p.see("<b>Better</b>")  # Notes are text, never HTML.
    assert await p.p.get_by_title("Patina 99.0.0 is available").count() == 1
    assert await p.p.get_by_role("button", name="Update to 99.0.0").is_disabled()
    await p.shot("updates-cannot")

    monkeypatch.setattr(updates, "obstacle", lambda demo: "")

    def fetch(self, version):
        time.sleep(1.5)
        raise updates.UpdateError("The connection was lost.")

    monkeypatch.setattr(updates.Updater, "_fetch", fetch)
    await p.p.reload()
    await p.click("Update to 99.0.0")
    await p.see("Open terminals are closed", p.dialog)
    await p.shot("updates-ask")
    await p.click("Update and restart", scope=p.dialog)
    await p.see("Downloading the new version")
    await p.see("The update was not installed. The connection was lost.")
    await p.p.get_by_label("Look for a new version once a day").uncheck()
    await p.see("Setting saved")
    assert a.core.db.setting("update_check") is False
    assert not p.problems, p.problems


@pytest.mark.ui
@pytest.mark.xdist_group("updates")
async def test_the_page_comes_back_after_an_update(installed, browser):
    i = installed
    i.base = f"http://127.0.0.1:{i.port}"
    i.start()
    i.post("/setup", username="admin", password="admin-password-1")
    p = await open_page(browser, i)
    await sign_in(p)
    await p.see("Overview")
    for version, edits, words in (("91.0.0", (), "Updated from 90.0.0 to 91.0.0."),
                                  ("92.0.0", (("patina/app.py", "    app = FastAPI(", "    1 / 0\n    app = FastAPI("),), "Patina went back to 91.0.0")):  # fmt: skip
        i.release(version, *edits)
        await p.go("/settings/updates")
        await p.click("Check now")
        await p.click(f"Update to {version}")
        await p.click("Update and restart", scope=p.dialog)
        await p.see(words)
        await p.shot(f"updates-{version}")
