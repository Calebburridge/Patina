import itertools
import os
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent.parent))

from patina import ops
from patina.driver import Registry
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
