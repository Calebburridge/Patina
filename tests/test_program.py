"""Runs the real program as a user would: starts it, loads it with 500 devices, and kills it at bad moments.

The kill tests use the start command, because a demo deletes its data. Its devices are still the simulated ones."""

import json
import os
import signal
import subprocess
import sys
import time
from argparse import Namespace
from pathlib import Path

import httpx
import pytest

from patina.__main__ import seed_demo, start_sim, stop_sim
from patina.core import Core
from patina.keystore import FileStore

pytestmark = [pytest.mark.scale, pytest.mark.xdist_group("program")]
ROOT = Path(__file__).parent.parent
PORT = 8431


class Program:
    def __init__(self, home, devices, mode="demo"):
        self.home, self.devices, self.mode = home, devices, mode
        self.c = httpx.Client(base_url=f"http://127.0.0.1:{PORT}/api", headers={"X-Patina": "1"}, timeout=120)
        self.p = None

    def cli(self, *args):
        return subprocess.run([sys.executable, "-m", "patina", "--home", str(self.home), *args], cwd=ROOT, capture_output=True, text=True, timeout=60)

    def start(self):
        self.out = open(self.home / "out.txt", "a")  # noqa: SIM115
        self.p = subprocess.Popen([sys.executable, "-m", "patina", "--home", str(self.home), self.mode,
                                   *(["--devices", str(self.devices)] if self.mode == "demo" else []), "--port", str(PORT), "--no-browser"], cwd=ROOT, stdout=self.out, stderr=self.out)  # fmt: skip
        for _ in range(600):
            try:
                self.c.get("/state")
                return
            except httpx.TransportError:
                assert self.p.poll() is None, (self.home / "out.txt").read_text()
                time.sleep(0.1)
        raise AssertionError("it did not start")

    def kill(self):
        self.p.kill() if sys.platform == "win32" else os.kill(self.p.pid, signal.SIGKILL)
        self.p.wait()

    def get(self, path):
        r = self.c.get(path)
        assert r.status_code == 200, r.text
        return r.json()

    def post(self, path, **body):
        r = self.c.post(path, json=body)
        assert r.status_code == 200, r.text
        return r.json()

    def finish(self, jid, timeout=300):
        end = time.time() + timeout
        while time.time() < end:
            j = self.get(f"/jobs/{jid}")
            if j["status"] not in ("queued", "running", "paused"):
                return j
            time.sleep(0.2)
        raise AssertionError("the job did not finish")


@pytest.fixture
def program(tmp_path, request):
    p = Program(tmp_path, getattr(request, "param", 22))
    p.start()
    p.post("/setup", username="admin", password="admin-password-1")
    p.c.put("/settings", json={"update_check": False}).raise_for_status()  # Tests stay off the internet.
    yield p
    r = p.cli("stop")
    assert "Stopped (demo)" in r.stdout, r.stdout + r.stderr
    assert p.p.wait(20) == 0


@pytest.mark.parametrize("program", [500], indirect=True)
def test_500_devices(program):
    p = program
    first = p.finish(p.get("/jobs")["items"][-1]["id"])
    assert first["counts"] == {"ok": 500}, first["counts"]
    report = {"first backup of 500 (s)": round(first["finished_at"] - first["started_at"], 1)}

    names = [d["name"] for d in p.get("/devices?limit=500")["items"]]
    broken = names[::50]
    for n in broken:
        assert p.cli("sim", "fault", n, "hang").returncode == 0
    p.post("/backup", all=True)
    jid = p.get("/jobs")["items"][0]["id"]

    # Pages must stay quick while the job runs.
    slow: dict[str, float] = {}
    t0 = time.time()
    healthy_done = 0.0
    while (j := p.get(f"/jobs/{jid}?status=running"))["status"] == "running" and time.time() - t0 < 300:
        for path in ("/overview", "/devices?q=SIM&sort=last_success", "/facets", "/findings", f"/jobs/{jid}"):
            t = time.time()
            p.get(path)
            slow[path] = max(slow.get(path, 0), time.time() - t)
        if not healthy_done and j["counts"].get("ok", 0) == 490:
            healthy_done = time.time() - t0
    j = p.get(f"/jobs/{jid}")
    assert j["counts"] == {"ok": 490, "failed": 10}, j["counts"]
    report["490 healthy devices done, with 10 hung (s)"] = round(healthy_done, 1)
    report["slowest page during the job (s)"] = {k.split("?")[0].replace(str(jid), "N"): round(v, 2) for k, v in slow.items()}
    assert max(slow.values()) < 2, slow
    assert healthy_done and healthy_done < 90

    for label, body in {"text": {"text": "ntp server"}, "regex": {"text": r"^\s*switchport trunk .*\b20\b", "regex": True}}.items():
        t = time.time()
        r = p.post("/search", **body)
        report[f"search, {label} (s)"] = round(time.time() - t, 2)
        assert r["searched"] == 500 and r["ms"] < 5000
    assert p.cli("sim", "clear", "all").returncode == 0

    plan = p.post("/plans/push", target={"platforms": ["cisco_ios", "cisco_iosxe"]}, body="ntp server 10.9.9.9", options={"batch_size": 50, "stop_after": 5})
    assert plan["device_count"] > 100
    r = p.finish(p.post(f"/plans/{plan['id']}/run", confirm_count=plan["device_count"])["job_id"])
    assert r["status"] == "ok", r["counts"]
    report[f"push to {plan['device_count']} in batches of 50 (s)"] = round(r["finished_at"] - r["started_at"], 1)
    print("\nSCALE " + json.dumps(report, indent=1))


@pytest.fixture
def installed(tmp_path):
    """Patina as installed for real use, so its data outlives it."""
    args = Namespace(devices=22)
    sim = start_sim(args, tmp_path)
    assert sim
    core = Core(tmp_path / "data")
    seed_demo(core, args, tmp_path)
    core.db.close()
    p = Program(tmp_path, 22, "start")
    p.start()
    p.post("/setup", username="admin", password="admin-password-1")
    assert p.finish(p.post("/backup", all=True)["job_id"])["status"] == "ok"
    yield p
    assert "Stopped (data)" in p.cli("stop").stdout
    assert p.p.wait(20) == 0
    assert (tmp_path / "data" / "patina.db").exists(), "only a demo is deleted"
    stop_sim(sim)


def leftovers(p):
    return (p.home / "demo").exists() or any((p.home / "keys").glob("*"))


def gone(p):
    """The cleaner needs a moment after the program was killed."""
    for _ in range(100):
        if not leftovers(p):
            return True
        time.sleep(0.1)
    return False


def test_a_demo_leaves_nothing_behind(tmp_path):
    p = Program(tmp_path, 3)
    real = tmp_path / "data" / "patina.db"
    real.parent.mkdir()
    real.write_text("not the demo's")

    def use_it():
        p.start()
        assert p.get("/state")["setup"], "every demo starts without an account"
        assert leftovers(p)
        p.post("/setup", username="admin", password="admin-password-1")
        assert [c["name"] for c in p.get("/credentials")] == ["Simulator login"]
        assert p.get("/devices")["total"] == 3 and p.get("/state")["real_devices"] == 0
        cid = p.post("/credentials", name="Mine", username="me", password="hunter2hunter2")["id"]
        p.post("/devices", name="my-switch", host="switch.invalid", platform="cisco_ios", credential_id=cid, enabled=False)
        assert p.get("/state")["real_devices"] == 1

    # Stopped normally.
    use_it()
    assert "Stopped (demo)" in p.cli("stop").stdout and p.p.wait(20) == 0
    assert not leftovers(p)
    # Killed. The helper cleans up.
    use_it()
    p.kill()
    assert gone(p), [f.name for f in p.home.rglob("*")]
    # Left over from a power cut, or from Patina 1.0: the next start clears it, key included.
    (tmp_path / "demo" / "drivers").mkdir(parents=True)
    core = Core(tmp_path / "demo")
    old = core.key.key_id
    core.db.insert("devices", name="old-switch", host="switch.invalid", port=22, platform="cisco_ios", created_at=0)
    core.db.close()
    use_it()
    assert FileStore(tmp_path / "keys").get(old) is None
    assert "Stopped (demo)" in p.cli("stop").stdout and p.p.wait(20) == 0
    assert not leftovers(p) and real.read_text() == "not the demo's"
    assert "deleted" in (tmp_path / "out.txt").read_text()


def test_killed_during_a_backup(installed):
    p = installed
    before = {d["id"]: d["running_id"] for d in p.get("/devices")["items"]}
    p.cli("sim", "fault", "all", "stall")  # Half a config, then silence, so the kill always lands in the middle.
    jid = p.post("/backup", all=True)["job_id"]
    time.sleep(1)
    p.kill()
    p.start()
    j = p.get(f"/jobs/{jid}")
    assert j["status"] == "interrupted" and j["counts"].get("interrupted", 0) >= 1, j["counts"]
    assert {d["id"]: d["running_id"] for d in p.get("/devices")["items"]} == before, "no partial capture was stored"
    p.cli("sim", "clear", "all")
    j = p.finish(p.post(f"/jobs/{jid}/retry")["job_id"])
    assert j["status"] == "ok", j["counts"]


def test_killed_during_a_push(installed):
    p = installed
    p.cli("sim", "fault", "all", "slow")
    d = next(x for x in p.get("/devices")["items"] if x["name"].startswith("SIM-ACC"))
    body = "\n".join(f"ntp server 10.9.8.{i}" for i in range(1, 200))
    plan = p.post("/plans/push", target={"device_ids": [d["id"]]}, body=body)
    jid = p.post(f"/plans/{plan['id']}/run", confirm_count=1)["job_id"]
    for _ in range(600):
        jd = p.get(f"/jobs/{jid}")["devices"][0]
        if jd["sent"] > 3:
            break
        time.sleep(0.05)
    assert jd["status"] == "running" and jd["sent"] > 3, jd
    p.kill()
    p.start()
    j = p.get(f"/jobs/{jid}")
    jd = j["devices"][0]
    assert j["status"] == "interrupted" and jd["status"] == "unknown", jd
    assert "after sending line" in jd["message"] and "Check this device" in jd["message"]


def test_command_line(program):
    p = program
    assert "SIM-ACC-01" in p.cli("sim", "list").stdout
    assert p.cli("sim", "fault", "nope", "hang").returncode == 1
    again = p.cli("demo", "--port", str(PORT), "--no-browser")
    assert again.returncode == 1 and "already in use" in again.stderr
    assert "stop Patina first" in p.cli("reset").stderr
    r = p.cli("start", "--host", "0.0.0.0", "--port", "8439")
    assert r.returncode == 1 and "needs HTTPS" in r.stderr
