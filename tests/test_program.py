"""Runs the real program as a user would: starts it, loads it with 500 devices, and kills it at bad moments."""

import json
import os
import signal
import subprocess
import sys
import time
from pathlib import Path

import httpx
import pytest

pytestmark = [pytest.mark.scale, pytest.mark.xdist_group("program")]
ROOT = Path(__file__).parent.parent
PORT = 8431


class Program:
    def __init__(self, home, devices):
        self.home, self.devices = home, devices
        self.c = httpx.Client(base_url=f"http://127.0.0.1:{PORT}/api", headers={"X-Patina": "1"}, timeout=120)
        self.p = None

    def cli(self, *args):
        return subprocess.run([sys.executable, "-m", "patina", "--home", str(self.home), *args], cwd=ROOT, capture_output=True, text=True, timeout=60)

    def start(self):
        self.out = open(self.home / "out.txt", "a")  # noqa: SIM115
        self.p = subprocess.Popen([sys.executable, "-m", "patina", "--home", str(self.home), "demo", "--devices", str(self.devices),
                                   "--port", str(PORT), "--no-browser"], cwd=ROOT, stdout=self.out, stderr=self.out)  # fmt: skip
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
        for _ in range(100):  # The simulator notices that its parent is gone, and frees its ports.
            if self.cli("sim", "list").returncode:
                return
            time.sleep(0.2)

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


def test_killed_during_a_backup(program):
    p = program
    p.finish(p.get("/jobs")["items"][-1]["id"])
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


def test_killed_during_a_push(program):
    p = program
    p.finish(p.get("/jobs")["items"][-1]["id"])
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
