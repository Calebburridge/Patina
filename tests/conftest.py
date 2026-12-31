import asyncio
import itertools
import os
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent.parent))

from patina import ops
from patina.driver import Registry
from patina.secret import Secret
from patina.session import DeviceSession, Timeouts
from patina.transport import Target
from patina_sim import fleet as sim_fleet
from patina_sim.device import PLATFORMS, SimDevice
from patina_sim.server import Fleet

REG = Registry()
ops.RETRY_DELAYS[:] = [0.1, 0.2]
_worker = int(os.environ.get("PYTEST_XDIST_WORKER", "gw0")[2:])
_net = itertools.count(1)


@pytest.fixture(scope="session")
def registry():
    return REG


class Lab:
    """A few simulated devices on their own loopback addresses."""

    def __init__(self, fleet: Fleet):
        self.fleet = fleet

    def __getitem__(self, name) -> SimDevice:
        return self.fleet.devices[name]

    @property
    def one(self) -> SimDevice:
        return next(iter(self.fleet.devices.values()))

    def driver(self, d: SimDevice):
        return REG.get(d.driver)

    def target(self, d: SimDevice, **kw) -> Target:
        base = dict(host=d.host, port=d.ssh_port, protocol="ssh", username=d.username, password=d.password,
                    enable_password=d.enable_password, connect_timeout=5)  # fmt: skip
        for k in ("password", "enable_password", "private_key"):
            if isinstance(kw.get(k, base.get(k)), str):
                kw[k] = Secret.of(kw.get(k, base.get(k)))
        return Target(**{**base, **kw})

    def session(self, d: SimDevice, *, check=lambda *a: None, silence=3.0, login=6.0, driver=None, **kw) -> DeviceSession:
        return DeviceSession(driver or self.driver(d), self.target(d, **kw), check, timeouts=Timeouts(silence, 60, login))

    def opener(self, d: SimDevice, **kw):
        async def go():
            s = self.session(d, **kw)
            await s.connect()
            return s

        return go


@pytest.fixture
async def lab_factory():
    fleets = []

    async def make(*kinds: str, ports: int = 6, time_scale: float = 0.01, control_port: int = 0, **spec) -> Lab:
        net = next(_net)
        devices = []
        for i, kind in enumerate(kinds):
            n = i + 1
            sp = {**sim_fleet.spec_for(kind, n, 0), **spec}
            devices.append(SimDevice(f"T-{kind}-{n}", kind, n, f"127.{30 + _worker * 4 + net // 200}.{net % 200}.{n}", 2222,
                                     2323 if sp.get("telnet") else 0, ports, sp, time_scale))  # fmt: skip
        fleet = Fleet(devices, control_port=control_port)
        await fleet.start()
        fleets.append(fleet)
        return Lab(fleet)

    yield make
    for f in fleets:
        await f.stop()


ALL_KINDS = list(PLATFORMS)


@pytest.fixture(autouse=True)
def key_folder(tmp_path, monkeypatch):
    """Tests keep keys in their own folder, never in this computer's keystore. test_credentials.py tries the real one."""
    monkeypatch.setenv("PATINA_KEYSTORE", f"file:{tmp_path / 'keys'}")
    return tmp_path / "keys"


@pytest.fixture
async def browser():
    pw = pytest.importorskip("playwright.async_api")
    async with pw.async_playwright() as p:
        b = await p.chromium.launch(channel=os.environ.get("PATINA_BROWSER") or None)
        yield b
        await b.close()


# -- the whole application -------------------------------------------------------------------------

ADMIN = ("admin", "admin-password-1")


class App:
    """A real Patina server on a loopback port, with simulated devices behind it."""

    def __init__(self, core, app, server, lab, base):
        self.core, self.app, self.server, self.lab, self.base = core, app, server, lab, base
        self.clients = []
        self.ids: dict[str, int] = {}

    def client(self, token: str | None = None):
        import httpx

        c = httpx.AsyncClient(base_url=self.base + "/api", headers={"X-Patina": "1"}, timeout=60)
        self.clients.append(c)
        return c

    async def login(self, name: str, password: str):
        c = self.client()
        r = await c.post("/login", json={"username": name, "password": password})
        assert r.status_code == 200, r.text
        return c

    async def user(self, role: str):
        pw = f"{role}-password-1"
        r = await self.admin.post("/users", json={"username": role, "role": role, "password": pw})
        assert r.status_code == 200, r.text
        return await self.login(role, pw)

    async def done(self, job_id: int) -> dict:
        await asyncio.wait_for(self.app.state.jobs.wait(job_id), 90)
        return (await self.admin.get(f"/jobs/{job_id}")).json()

    async def backup(self, *names: str) -> dict:
        body = {"device_ids": [self.ids[n] for n in names]} if names else {"all": True}
        r = await self.admin.post("/backup", json=body)
        assert r.status_code == 200, r.text
        return await self.done(r.json()["job_id"])

    async def plan(self, names, body, mode="config", client=None, **kw) -> dict:
        options = kw.pop("options", {})
        r = await (client or self.admin).post("/plans/push", json={
            "target": {"device_ids": [self.ids[n] for n in names]}, "body": body, "mode": mode, "options": options, **kw})  # fmt: skip
        assert r.status_code == 200, r.text
        return r.json()

    async def run(self, plan: dict, client=None, wait=True):
        r = await (client or self.admin).post(f"/plans/{plan['id']}/run", json={"confirm_count": plan["device_count"]})
        assert r.status_code == 200, r.text
        return await self.done(r.json()["job_id"]) if wait else r.json()["job_id"]

    async def push(self, names, body, **kw) -> dict:
        return await self.run(await self.plan(names, body, **kw))


@pytest.fixture
async def make_app(lab_factory, tmp_path):
    import uvicorn

    from patina.app import create_app
    from patina.core import Core

    running = []

    async def make(*kinds: str, home=None, setup=True, setup_code="", **spec) -> App:
        lab = await lab_factory(*kinds, **spec) if kinds else None
        core = Core(home or tmp_path / "home")
        core.db.set_setting("silence_timeout", 4)
        core.db.set_setting("connect_timeout", 4)
        core.db.run("UPDATE schedules SET enabled=0")
        app = create_app(core, setup_code=setup_code, allowed_hosts={"127.0.0.1", "localhost"})
        server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=0, log_level="warning", access_log=False, timeout_graceful_shutdown=2))
        task = asyncio.ensure_future(server.serve())
        while not server.started:
            assert not task.done(), "the server did not start"
            await asyncio.sleep(0.02)
        port = server.servers[0].sockets[0].getsockname()[1]
        a = App(core, app, server, lab, f"http://127.0.0.1:{port}")
        a.task = task
        running.append(a)
        if not setup:
            return a
        a.admin = a.client()
        r = await a.admin.post("/setup", json={"username": ADMIN[0], "password": ADMIN[1]})
        assert r.status_code == 200, r.text
        r = await a.admin.post("/credentials", json={"name": "Lab", "username": "netops", "password": "sim-pass", "enable": "sim-enable"})
        assert r.status_code == 200, r.text
        for d in lab.fleet.devices.values() if lab else []:
            telnet = bool(d.telnet_port)
            r = await a.admin.post("/devices", json={
                "name": d.name, "host": d.host, "port": d.telnet_port if telnet else d.ssh_port, "protocol": "telnet" if telnet else "ssh",
                "allow_telnet": telnet, "platform": d.driver, "site": "Lab", "allow_legacy": bool(d.spec.get("legacy"))})  # fmt: skip
            assert r.status_code == 200, r.text
            a.ids[d.name] = r.json()["id"]
        return a

    yield make
    for a in running:
        for c in a.clients:
            await c.aclose()
        a.server.should_exit = True
        await asyncio.wait_for(a.task, 40)


def pytest_terminal_summary(terminalreporter):
    """On GitHub, show each failure on the run's summary page, where it can be read without signing in."""
    if os.environ.get("GITHUB_ACTIONS"):
        for r in [*terminalreporter.stats.get("failed", []), *terminalreporter.stats.get("error", [])]:
            text = str(r.longrepr)[-3500:].replace("%", "%25").replace("\r", "").replace("\n", "%0A")
            terminalreporter.write_line(f"::error title={r.nodeid.replace(',', ' ').replace(':', '.')}::{text}")
