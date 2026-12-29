"""One simulated device: its config, its saved config, its timers and its faults."""

from __future__ import annotations

import asyncio
import re
import time
from typing import Any

from . import configs, junos_cli
from .indent_cli import AosCx, AosS, Asa, Cli, Comware, Ios, Nxos, Os9, Os10
from .tree import Config, Node

FAULTS = {
    "auth_fail": "Reject every login",
    "enable_fail": "Reject the enable password",
    "hang": "Accept the login, then never answer",
    "hang_connect": "Accept the TCP connection, then stay silent",
    "refuse": "Refuse connections",
    "disconnect": "Drop the session half way through a config",
    "stall": "Stop sending half way through a config",
    "truncate": "Return part of the config, then a normal prompt",
    "denied": "Answer 'authorization failed' instead of the config",
    "empty": "Return an empty config",
    "slow": "Trickle output slowly",
    "pager_stuck": "Ignore the command that turns paging off",
    "hostkey": "Present a different SSH host key",
    "save_fail": "Fail to save the startup config",
    "commit_fail": "Fail at commit (Junos, OS10)",
    "cutoff": "Refuse new logins after any config change, until it is undone",
    "drop_on_config": "Drop the session after the third config line",
}

# platform: CLI class, driver name Patina should use, model, version
PLATFORMS: dict[str, tuple[type[Cli], str, str, str]] = {
    "ios": (Ios, "cisco_ios", "WS-C2960X-48FPD-L", "15.2(7)E8"),
    "iosxe": (Ios, "cisco_iosxe", "C9300-48P", "17.12.4"),
    "wlc": (Ios, "cisco_iosxe", "C9800-40-K9", "17.12.4"),
    "nxos": (Nxos, "cisco_nxos", "Nexus9000 C93180YC-FX3", "10.3(4a)"),
    "asa": (Asa, "cisco_asa", "ASA5516", "9.16(4)"),
    "junos": (junos_cli.Junos, "juniper_junos", "ex4300-48p", "23.4R2-S3.9"),
    "aoscx": (AosCx, "aruba_aoscx", "JL659A 6300M", "FL.10.13.1040"),
    "aoss": (AosS, "aruba_aoss", "J9729A", "WB.16.11.0015"),
    "comware": (Comware, "hpe_comware", "5130-48G-PoE+-4SFP+", "7.1.070, Release 3507P06"),
    "os10": (Os10, "dell_os10", "S4148F-ON", "10.5.5.6"),
    "os9": (Os9, "dell_os9", "S4810", "9.14(2.18)"),
}


class SimDevice:
    def __init__(self, name: str, platform: str, index: int, host: str, ssh_port: int, telnet_port: int = 0,
                 ports: int = 12, spec: dict[str, Any] | None = None, time_scale: float = 1.0):  # fmt: skip
        self.name, self.kind, self.index = name, platform, index
        self.platform = "iosxe" if platform == "wlc" else platform
        self.host, self.ssh_port, self.telnet_port = host, ssh_port, telnet_port
        self.cli, self.driver, self.model, self.version = PLATFORMS[platform]
        self.spec = spec or {}
        self.model = self.spec.get("model", self.model)
        self.username = self.spec.get("username", "netops")
        self.password = self.spec.get("password", "sim-pass")
        self.enable_password = self.spec.get("enable", "sim-enable")
        self.serial = f"SIM{index:08d}"
        self.time_scale = time_scale
        self.fault = ""
        self.cut_off = False
        self.reads = 0
        self.logins = 0
        self.authorized_key = self.spec.get("authorized_key", "")
        self.auth_log: list[str] = []
        self.commands: list[str] = []
        self.changed_at = self.saved_at = time.time() - 86400 * (index % 40 + 1)
        self.changed_by = "netops"
        text = self._start_text(ports)
        self.config = Config("")
        if platform == "junos":
            self.config.root = junos_cli.parse(text)[0]
        else:
            self.config = Config(text)
        self.startup: Node = self.config.snapshot()
        self.candidate: Node | None = None
        self.checkpoints: dict[str, Node] = {}
        self.pending: Node | None = None
        self.locked_by: Any = None
        self._timer: asyncio.TimerHandle | None = None
        self.on_change: Any = None  # set by the fleet: saves state, sends syslog

    def _start_text(self, ports: int) -> str:
        n, h, k = self.index, self.name, self.kind
        if k == "ios":
            return configs.ios(n, h, ports, bool(self.spec.get("legacy")))
        if k == "wlc":
            return configs.wlc(n, h)
        if k == "asa":
            return configs.asa(n, h)
        if k == "aoss":
            return configs.aoss(n, h)
        return getattr(configs, k)(n, h, ports)

    @property
    def hostname(self) -> str:
        if self.platform == "junos":
            system = self.config.root.find("system")
            for k in system.kids if system else []:
                if k.text.startswith("host-name "):
                    return k.text.split()[1].rstrip(";")
            return "Amnesiac"
        for k in self.config.root.kids:
            m = re.match(r'(?:hostname|sysname) "?([^"\s]+)', k.text)
            if m:
                return m[1]
        return "switch"

    # -- change tracking and timers -------------------------------------------------------

    def on_config_change(self) -> None:
        self.changed_at = time.time()
        if self.fault == "cutoff":
            self.cut_off = True
        if self.on_change:
            self.on_change(self)

    def on_revert(self) -> None:
        self.cut_off = False
        self.changed_at = time.time()
        if self.on_change:
            self.on_change(self)

    def arm_revert(self, minutes: int) -> None:
        if self._timer:
            self._timer.cancel()
        self.pending = self.config.snapshot()
        self._timer = asyncio.get_running_loop().call_later(minutes * 60 * self.time_scale, self.revert)

    def confirm(self) -> bool:
        had = self.pending is not None
        if self._timer:
            self._timer.cancel()
        self._timer, self.pending = None, None
        return had

    def revert(self) -> None:
        if self.pending is not None:
            self.config.root = self.pending
            self.confirm()
            self.on_revert()

    def save(self) -> None:
        self.startup = self.config.snapshot()
        self.saved_at = time.time()
        if self.on_change:
            self.on_change(self)

    def reload(self) -> None:
        self.config.root = self.startup.copy()
        self.confirm()
        self.on_revert()

    # -- control ---------------------------------------------------------------------------

    def outside_change(self, text: str = "") -> str:
        """Someone edits the device without Patina."""
        root = self.config.root
        stamp = text or f"Changed by hand {time.strftime('%H:%M:%S')}"
        if self.platform == "junos":
            intf = root.find("interfaces")
            port = intf.kids[0] if intf else root
            port.kids = [k for k in port.kids if not k.text.startswith("description")]
            port.kids.insert(0, Node(f'description "{stamp}";'))
            what = port.text
        else:
            port = next(k for k in root.kids if k.text.startswith("interface ") and k.kids)
            key = "name" if self.platform == "aoss" else "description"
            port.kids = [k for k in port.kids if not k.text.startswith(key + " ")]
            port.kids.insert(0, Node(f'{key} "{stamp}"' if key == "name" else f"{key} {stamp}"))
            what = port.text
        self.changed_by = "someone-else"
        self.on_config_change()
        return what

    def to_state(self) -> dict:
        def dump(n: Node) -> list:
            return [n.text, [dump(k) for k in n.kids]]

        return {"kind": self.kind, "running": dump(self.config.root), "startup": dump(self.startup), "fault": self.fault,
                "changed_at": self.changed_at, "saved_at": self.saved_at, "changed_by": self.changed_by}  # fmt: skip

    def load_state(self, st: dict) -> None:
        def load(x: list) -> Node:
            return Node(x[0], [load(k) for k in x[1]])

        if st.get("kind") != self.kind:
            return
        self.config.root, self.startup = load(st["running"]), load(st["startup"])
        self.fault = st.get("fault", "")
        self.changed_at, self.saved_at, self.changed_by = st["changed_at"], st["saved_at"], st["changed_by"]
