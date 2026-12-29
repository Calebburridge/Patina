"""Builds sets of simulated devices."""

from __future__ import annotations

from pathlib import Path

from .device import PLATFORMS, SimDevice
from .server import Fleet

SITES = ["Main Campus", "North Clinic", "South Clinic", "Data Center", "Warehouse"]
ROLE = {"ios": "ACC", "iosxe": "DIST", "wlc": "WLC", "nxos": "DC", "asa": "FW", "junos": "EDGE", "aoscx": "CX", "aoss": "PROCURVE",
        "comware": "HPE", "os10": "TOR", "os9": "FTOS"}  # fmt: skip
GROUP = {"ios": "Access switches", "iosxe": "Distribution", "wlc": "Wireless controllers", "nxos": "Data center", "asa": "Firewalls",
         "junos": "Juniper", "aoscx": "Aruba", "aoss": "Aruba", "comware": "HPE", "os10": "Dell", "os9": "Dell"}  # fmt: skip
SSH_PORT, TELNET_PORT = 2222, 2323


def spec_for(kind: str, n: int, round_no: int) -> dict:
    """Spread the awkward traits real networks have across the fleet."""
    spec: dict = {}
    if kind == "ios":
        spec["motd"] = "*" * 40 + "\n* Property of SIM. Unauthorized use # prohibited >\n" + "*" * 40
        if round_no == 1:
            spec.update(legacy=True, telnet=True)
    if kind == "aoss":
        spec["press_key"] = True
    if kind in ("nxos", "junos", "aoscx"):
        spec["kbdint"] = n % 2 == 0
    if kind == "os9":
        spec["telnet"] = True
    if kind == "iosxe" and round_no % 3 == 2:
        spec["priv15"] = True
    return spec


def build(count: int, *, base: str = "127.20", ports: int = 12, time_scale: float = 1.0, ssh_port: int = SSH_PORT,
          telnet_port: int = TELNET_PORT) -> list[SimDevice]:  # fmt: skip
    kinds = list(PLATFORMS)
    devices = []
    for i in range(count):
        kind, round_no = kinds[i % len(kinds)], i // len(kinds)
        n = i + 1
        spec = spec_for(kind, n, round_no)
        name = f"SIM-{ROLE[kind]}-{round_no + 1:02d}"
        host = f"{base}.{n // 250}.{n % 250 + 1}"
        devices.append(SimDevice(name, kind, n, host, ssh_port, telnet_port if spec.get("telnet") else 0, ports, spec, time_scale))
    return devices


def inventory(devices: list[SimDevice]) -> list[dict]:
    """The same devices as rows for Patina's importer."""
    rows = []
    for d in devices:
        legacy = bool(d.spec.get("legacy"))
        telnet_only = d.kind == "os9" and (d.index // len(PLATFORMS)) % 2 == 1
        rows.append({
            "name": d.name, "host": d.host, "port": d.telnet_port if telnet_only else d.ssh_port,
            "protocol": "telnet" if telnet_only else "ssh", "platform": d.driver, "group": GROUP[d.kind],
            "site": SITES[d.index % len(SITES)], "tags": "legacy" if legacy else "",
            "allow_legacy": legacy, "allow_telnet": telnet_only,
        })  # fmt: skip
    return rows


async def start(count: int, state_file: Path | None = None, control_port: int = 0, syslog=None, **kw) -> Fleet:
    fleet = Fleet(build(count, **kw), state_file, control_port, syslog)
    await fleet.start()
    return fleet
