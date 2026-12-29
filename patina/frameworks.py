"""Compliance frameworks, reduced to the part that a device config can prove.

The control numbers come from the published standards. The titles are short descriptions in our own words, and which rule
belongs to which control is Patina's reading, not an official mapping. A passing score is evidence for an audit. It is not
a certification.
"""

from __future__ import annotations

import json
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .core import Core

FRAMEWORKS: dict[str, dict] = {
    "nist": {"name": "NIST SP 800-53", "version": "Revision 5", "controls": {
        "AC-3": "Access is limited to approved sources", "AC-7": "Failed logins are limited",
        "AC-8": "A notice is shown before login", "AC-12": "Idle sessions end by themselves",
        "AC-17(2)": "Remote access is encrypted", "AU-3": "Log entries hold enough detail",
        "AU-4(1)": "Logs are copied to another system", "AU-8": "Log entries carry a time stamp",
        "AU-12": "Administrative actions are logged", "CM-6": "Devices follow secure settings",
        "CM-7": "Services that are not needed are off", "IA-2": "Each administrator is identified",
        "IA-5(1)": "Stored passwords are protected", "SC-8": "Management traffic is protected in transit",
        "SC-45": "Clocks are synchronized"}},
    "pci": {"name": "PCI DSS", "version": "v4.0.1", "controls": {
        "2.2.2": "Vendor defaults are not in use", "2.2.4": "Only needed services are on",
        "2.2.7": "Administrator access is encrypted", "8.2.8": "Sessions end after 15 idle minutes",
        "8.3.1": "Administrators are authenticated", "8.3.2": "Stored and sent passwords are unreadable",
        "8.3.4": "Failed logins are limited", "10.2.1.2": "Administrator actions are logged", "10.2.2": "Log entries hold date, time and other details",
        "10.3.3": "Logs are copied to a central server", "10.6.1": "Clocks are synchronized"}},
    "hipaa": {"name": "HIPAA Security Rule", "version": "45 CFR 164, Subpart C", "controls": {
        "164.308(a)(5)(ii)(C)": "Login attempts are monitored", "164.308(a)(5)(ii)(D)": "Passwords are safeguarded",
        "164.312(a)(1)": "Access is limited to those allowed", "164.312(a)(2)(iii)": "Idle sessions are logged off",
        "164.312(b)": "Activity is recorded", "164.312(d)": "Each person is authenticated",
        "164.312(e)(1)": "Data is protected in transit"}},
    "iso27001": {"name": "ISO/IEC 27001", "version": "2022, Annex A", "controls": {
        "A.5.17": "Passwords and keys are protected", "A.8.2": "Privileged access is restricted",
        "A.8.5": "Logins are secure", "A.8.9": "Devices follow a managed configuration", "A.8.15": "Activity is logged",
        "A.8.17": "Clocks are synchronized", "A.8.20": "Network devices are secured",
        "A.8.21": "Network services are secured", "A.8.24": "Encryption is used"}},
    "cis": {"name": "CIS Controls", "version": "v8.1", "controls": {
        "4.2": "Network devices follow a secure configuration", "4.3": "Idle sessions lock by themselves",
        "4.7": "Default accounts and passwords are managed", "4.8": "Services that are not needed are off",
        "5.2": "Passwords are strong and protected", "8.2": "Audit logs are collected", "8.4": "Clocks are synchronized",
        "8.9": "Logs are kept in one place", "12.3": "Network devices are managed securely",
        "12.5": "Network logins are checked centrally", "12.6": "Management uses secure protocols"}},
}  # fmt: skip

_IOS = ["cisco_ios", "cisco_iosxe"]


def _c(nist: str = "", pci: str = "", hipaa: str = "", iso: str = "", cis: str = "") -> dict[str, list[str]]:
    given = {"nist": nist, "pci": pci, "hipaa": hipaa, "iso27001": iso, "cis": cis}
    return {k: v.split() for k, v in given.items() if v}


# The rules every installation starts with, by name.
STARTER_CONTROLS = {
    "No default SNMP communities": _c("IA-5(1) CM-6", "2.2.2", "164.312(d)", "A.5.17 A.8.9", "4.7"),
    "VTY lines accept SSH only": _c("AC-17(2) SC-8", "2.2.7", "164.312(e)(1)", "A.8.20 A.8.24", "12.6"),
    "No Telnet server": _c("AC-17(2) CM-7 SC-8", "2.2.4 2.2.7", "164.312(e)(1)", "A.8.20 A.8.24", "4.8 12.6"),
    "HTTP server is off": _c("CM-7 SC-8", "2.2.4 2.2.7", "164.312(e)(1)", "A.8.21", "4.8 12.6"),
    # Not PCI 8.3.2: that asks for strong cryptography, and type 7 can be reversed.
    "Password encryption is on": _c("IA-5(1)", hipaa="164.308(a)(5)(ii)(D)", iso="A.5.17", cis="5.2"),
    "NTP is configured": _c("SC-45 AU-8", "10.6.1", "164.312(b)", "A.8.17", "8.4"),
    "Logs go to a remote server": _c("AU-4(1)", "10.3.3", "164.312(b)", "A.8.15", "8.2 8.9"),
    "No clear-text or type 7 user passwords": _c("IA-5(1)", "8.3.2", "164.308(a)(5)(ii)(D)", "A.5.17", "5.2"),
}

# Added when a framework that needs them is switched on.
LIBRARY = [
    dict(name="SSH version 2 only", severity="high", kind="must", platforms=_IOS, pattern=r"^ip ssh version 2\s*$",
         description="SSH version 1 can be broken. Some newer releases use only version 2 and may not show this line.",
         fix="ip ssh version 2", controls=_c("AC-17(2) SC-8", "2.2.7", "164.312(e)(1)", "A.8.24", "12.6")),
    dict(name="Idle sessions close within 15 minutes", severity="medium", kind="must_not",
         platforms=[*_IOS, "cisco_nxos", "dell_os9"],
         pattern=r"^\s*exec-timeout (?:0(?: 0)?|(?:1[6-9]|[2-9]\d|\d{3,5})(?: \d+)?)\s*$",
         description="An open session on an unattended screen is a way in. Finds a timeout that is off or longer than 15 minutes.",
         fix="", controls=_c("AC-12", "8.2.8", "164.312(a)(2)(iii)", "A.8.5", "4.3")),
    dict(name="A login banner is set", severity="low", kind="must", platforms=[],
         pattern=r"(?i)^\s*(?:banner (?:motd|login|exec)|header (?:legal|login|motd|shell)|(?:announcement|message) \S)",
         description="Tells people that access is restricted and monitored.", fix="",
         controls=_c("AC-8", iso="A.8.5")),
    dict(name="Logins are checked by a central server", severity="medium", kind="must",
         platforms=[*_IOS, "cisco_nxos", "cisco_asa", "aruba_aoscx", "juniper_junos"],
         pattern=r"(?i)^\s*(?:aaa authentication login \S+ (?:group (?!local\b)|(?:tacacs|radius))|aaa authentication (?:ssh|enable) console (?!LOCAL\b)"
                 r"|authentication-order .*(?:tacplus|radius))",
         description="With TACACS+ or RADIUS, people have their own accounts, and one change removes access everywhere.", fix="",
         controls=_c("IA-2", "8.3.1", "164.312(d)", "A.8.2 A.8.5", "12.5")),
    dict(name="No enable password in weak form", severity="high", kind="must_not", platforms=_IOS, pattern=r"^enable password ",
         description="Use enable secret. The older form can be read by anyone who sees the config.", fix="",
         controls=_c("IA-5(1)", "8.3.2", "164.308(a)(5)(ii)(D)", "A.5.17", "5.2")),
    dict(name="SNMP uses version 3 only", severity="medium", kind="must_not", platforms=[],
         pattern=r"(?i)^\s*(?:snmp-server community |snmp-agent community |community \S+ \{)",
         description="Versions 1 and 2c send the community string and all data in clear text.", fix="",
         controls=_c("SC-8 IA-5(1)", "2.2.7 8.3.2", "164.312(e)(1)", "A.8.24", "12.6")),
    dict(name="SNMP cannot change settings", severity="high", kind="must_not", platforms=[],
         pattern=r"(?i)^\s*(?:snmp-server community \S+(?: view \S+)? (?:rw\b|(?:manager |operator )?unrestricted\b|group network-admin\b)"
                 r"|snmp-agent community write |authorization read-write;)",
         description="A community with write access can reconfigure the device.", fix="",
         controls=_c("AC-3 CM-6", "2.2.4", "164.312(a)(1)", "A.8.2 A.8.9", "4.2 12.3")),
    dict(name="VTY lines are limited to approved addresses", severity="medium", kind="must", platforms=_IOS, section=r"^line vty ",
         pattern=r"^\s*access-class \S+ in\b", description="Only the management network should reach the login prompt.", fix="",
         controls=_c("AC-3", hipaa="164.312(a)(1)", iso="A.8.20", cis="12.3")),
    dict(name="Failed logins are limited", severity="medium", kind="must", platforms=_IOS,
         pattern=r"^(?:login block-for \d+ attempts \d+ within \d+|aaa local authentication attempts max-fail \d+)",
         description="Slows down password guessing. Any limit passes. PCI DSS asks for 30 minutes after 10 attempts at most, so check your numbers.", fix="login block-for 120 attempts 3 within 60",
         controls=_c("AC-7", "8.3.4", "164.308(a)(5)(ii)(C)", "A.8.5", "4.2")),
    dict(name="Config changes are logged", severity="medium", kind="must", platforms=_IOS, pattern=r"^\s{2,}logging enable\s*$",
         description="Records who entered which command, on the device itself.",
         fix="archive\n log config\n  logging enable\n  hidekeys\n  notify syslog",
         controls=_c("AU-12 AU-3", "10.2.1.2", "164.312(b)", "A.8.15", "8.2")),
    dict(name="Log entries have a date and time", severity="low", kind="must", platforms=_IOS, pattern=r"^service timestamps log datetime\b",
         description="Without it, entries show only the time since the last reload.", fix="service timestamps log datetime msec localtime show-timezone",
         controls=_c("AU-8 AU-3", "10.2.2", "164.312(b)", "A.8.15", "8.2")),
    dict(name="Old services are off", severity="low", kind="must_not", platforms=_IOS,
         pattern=r"^(?:service (?:tcp|udp)-small-servers|service finger|ip finger|service pad|ip bootp server)\b",
         description="These services are rarely needed and give an attacker more to try.",
         fix="no service tcp-small-servers\nno service udp-small-servers\nno ip finger\nno service pad\nno ip bootp server",
         controls=_c("CM-7", "2.2.4", iso="A.8.21", cis="4.8")),
    dict(name="IP source routing is off", severity="medium", kind="must", platforms=_IOS, pattern=r"^no ip source-route\s*$",
         description="Source routing lets a sender choose the path and get around filters.", fix="no ip source-route",
         controls=_c("CM-7 CM-6", "2.2.4", iso="A.8.20", cis="4.2 4.8")),
]  # fmt: skip


def clean(controls: dict[str, list[str]]) -> dict[str, list[str]]:
    """Checks what a user typed. Control numbers are free text, because a standard has more of them than Patina can test."""
    out = {}
    for fw, ids in controls.items():
        if fw not in FRAMEWORKS:
            raise ValueError(f"Unknown framework: {fw}")
        ids = list(dict.fromkeys(i.strip() for i in ids if i.strip()))
        if any(len(i) > 40 for i in ids) or len(ids) > 30:
            raise ValueError("Use up to 30 control numbers of up to 40 characters.")
        if ids:
            out[fw] = ids
    return out


def enabled(core: Core) -> list[str]:
    return [f for f in core.db.setting("_frameworks") or [] if f in FRAMEWORKS]


def link_starter_rules(core: Core) -> None:
    """Rules from an older Patina do not know their controls yet. A rule the user already mapped is left alone."""
    for name, controls in STARTER_CONTROLS.items():
        core.db.run("UPDATE rules SET controls=? WHERE name=? AND controls='{}'", json.dumps(controls), name)


def switch(core: Core, wanted: list[str]) -> int:
    """Set which frameworks are on, and add the rules they need. Rules are never removed here, because someone may rely on them."""
    before, added = set(enabled(core)), 0
    with core.db.tx():
        core.db.set_setting("_frameworks", [f for f in FRAMEWORKS if f in wanted])
        have = {r["name"].lower() for r in core.db.all("SELECT name FROM rules")}
        for r in LIBRARY:
            if r["name"].lower() not in have and set(r["controls"]) & (set(wanted) - before):
                core.db.insert("rules", **{"section": "", "is_regex": 1, **r, "platforms": json.dumps(r["platforms"]), "controls": json.dumps(r["controls"])})
                added += 1
    return added


def report(core: Core) -> list[dict]:
    """Every framework, and for each that is on, the state of every control."""
    on = enabled(core)
    out = [{"id": k, "name": f["name"], "version": f["version"], "enabled": k in on} for k, f in FRAMEWORKS.items()]
    if not on:
        return out
    rules = [{**r, "controls": json.loads(r["controls"])} for r in core.db.all("SELECT id, name, enabled, controls FROM rules ORDER BY name")]
    found: dict[int, list[tuple[int, str]]] = {}
    for f in core.db.all("SELECT f.rule_id, f.device_id, f.status FROM findings f JOIN devices d ON d.id=f.device_id WHERE d.enabled=1"):
        found.setdefault(f["rule_id"], []).append((f["device_id"], f["status"]))
    for fw in out:
        if not fw["enabled"]:
            continue
        titles = FRAMEWORKS[fw["id"]]["controls"]
        used = [c for r in rules for c in r["controls"].get(fw["id"], [])]
        controls, bad_devices, all_devices = [], set(), set()
        for cid in dict.fromkeys([*titles, *used]):
            mine = [r for r in rules if cid in r["controls"].get(fw["id"], []) and r["enabled"]]
            rows = [x for r in mine for x in found.get(r["id"], [])]
            devices, bad = {d for d, _ in rows}, {d for d, s in rows if s in ("fail", "error")}
            checked = {d for d, s in rows if s != "na"}
            all_devices |= checked
            bad_devices |= bad
            controls.append({"id": cid, "title": titles.get(cid, "Added by you"), "rules": [r["id"] for r in mine],
                             "status": "fail" if bad else "pass" if checked else "na", "failing": len(bad), "devices": len(devices)})  # fmt: skip
        fw |= {"controls": controls, "devices": len(all_devices), "devices_failing": len(bad_devices)}
    return out
