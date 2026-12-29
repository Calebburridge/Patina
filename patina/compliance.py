"""Rules about what a config must or must not contain."""

from __future__ import annotations

import json
import time
from typing import TYPE_CHECKING

import regex

from .driver import RE_TIMEOUT, DriverError, compile_re

if TYPE_CHECKING:
    from .core import Core

_CISCO = ["cisco_ios", "cisco_iosxe"]

STARTER_RULES = [
    dict(name="No default SNMP communities", severity="critical", kind="must_not", platforms=[],
         pattern=r'(?i)^\s*(?:snmp-server community "?(?:public|private)\b|community (?:public|private)\b|snmp-agent community \S+ (?:simple )?(?:public|private)\b)',
         description="The communities public and private are the first ones an attacker tries.",
         fix=""),
    dict(name="VTY lines accept SSH only", severity="high", kind="must", platforms=_CISCO, section=r"^line vty ",
         pattern=r"^\s*transport input ssh\s*$", description="Every VTY block must allow SSH and nothing else.",
         fix="line vty 0 15\n transport input ssh"),
    dict(name="No Telnet server", severity="high", kind="must_not",
         platforms=["cisco_nxos", "juniper_junos", "aruba_aoss", "hpe_comware", "dell_os10", "dell_os9"],
         pattern=r"^\s*(?:feature telnet|telnet;|telnet-server|telnet server enable|ip telnet server enable)\s*$",
         description="Telnet sends passwords in clear text.", fix=""),
    dict(name="HTTP server is off", severity="medium", kind="must_not", platforms=_CISCO, pattern=r"^ip http server\s*$",
         description="The unencrypted web interface should be disabled.", fix="no ip http server"),
    dict(name="Password encryption is on", severity="medium", kind="must", platforms=_CISCO,
         pattern=r"^service password-encryption\s*$", description="Keeps type 0 passwords out of the config.",
         fix="service password-encryption"),
    dict(name="NTP is configured", severity="medium", kind="must", platforms=[],
         pattern=r"(?i)^\s*(?:ntp server \S+|server \S+;|ntp-service unicast-server \S+|sntp server )",
         description="Without a common clock, logs from different devices cannot be compared.", fix=""),
    dict(name="Logs go to a remote server", severity="medium", kind="must", platforms=[],
         pattern=r"(?i)^\s*(?:logging (?:host |server )?(?:\S+ )?\d+\.\d+\.\d+\.\d+|host \S+ \{|info-center loghost)",
         description="Local logs are lost in a reload.", fix=""),
    dict(name="No clear-text or type 7 user passwords", severity="high", kind="must_not", platforms=_CISCO,
         pattern=r"^\s*username \S+ (?:privilege \d+ )?password (?:0|7) ",
         description="Type 0 and type 7 can be read by anyone who sees the config. Use a secret instead.", fix=""),
]  # fmt: skip
for _r in STARTER_RULES:
    _r.setdefault("section", "")


def blocks(text: str, header: regex.Pattern) -> list[tuple[int, str, list[tuple[int, str]]]]:
    """Sections whose first line matches, with the more deeply indented lines below it."""
    lines, out = text.split("\n"), []
    i = 0
    while i < len(lines):
        if header.search(lines[i], timeout=RE_TIMEOUT):
            depth = len(lines[i]) - len(lines[i].lstrip())
            body, j = [], i + 1
            while j < len(lines) and lines[j].strip() and len(lines[j]) - len(lines[j].lstrip()) > depth:
                body.append((j + 1, lines[j]))
                j += 1
            out.append((i + 1, lines[i].strip(), body))
            i = j
        else:
            i += 1
    return out


def evaluate(rule: dict, text: str) -> tuple[str, list[dict]]:
    """Returns ('pass' | 'fail' | 'na' | 'error', evidence lines)."""
    try:
        pattern = compile_re(rule["pattern"] if rule["is_regex"] else regex.escape(rule["pattern"]))
        if rule["section"]:
            found = blocks(text, compile_re(rule["section"]))
            if not found:
                return "na", []
            bad = []
            for number, head, body in found:
                hits = [(n, ln) for n, ln in body if pattern.search(ln, timeout=RE_TIMEOUT)]
                if rule["kind"] == "must" and not hits:
                    bad.append({"line": number, "text": head, "why": "missing here"})
                elif rule["kind"] == "must_not":
                    bad += [{"line": n, "text": f"{head} > {ln.strip()}", "why": "not allowed"} for n, ln in hits]
            return ("fail", bad[:20]) if bad else ("pass", [])
        hits = [(n, ln) for n, ln in enumerate(text.split("\n"), 1) if pattern.search(ln, timeout=RE_TIMEOUT)]
        if rule["kind"] == "must":
            return ("pass", []) if hits else ("fail", [{"line": 0, "text": "", "why": "no matching line"}])
        return ("fail", [{"line": n, "text": ln.strip(), "why": "not allowed"} for n, ln in hits[:20]]) if hits else ("pass", [])
    except TimeoutError:
        return "error", [{"line": 0, "text": "", "why": "The pattern took too long and was stopped. Simplify it."}]
    except DriverError as exc:
        return "error", [{"line": 0, "text": "", "why": str(exc)}]


def check_device(core: Core, device_id: int, rules: list[dict] | None = None) -> list[dict]:
    """Evaluate every rule in scope for one device. Returns the rules it has just started to fail."""
    db = core.db
    d = db.one("SELECT id, name, platform, group_id, running_id FROM devices WHERE id=?", device_id)
    if not d or not d["running_id"]:
        return []
    rules = rules if rules is not None else db.all("SELECT * FROM rules WHERE enabled=1")
    text = core.raw(d["running_id"])
    drv = core.driver(d["platform"])
    old = {r["rule_id"]: r for r in db.all("SELECT * FROM findings WHERE device_id=?", device_id)}
    now, newly, keep = time.time(), [], set()
    rows = []
    for r in rules:
        platforms, groups = json.loads(r["platforms"]), json.loads(r["group_ids"])
        if (platforms and d["platform"] not in platforms) or (groups and d["group_id"] not in groups):
            continue
        status, detail = evaluate(r, text)
        for item in detail:
            # Mask the original line, not the "header > line" form, so the secret patterns still match.
            item["text"] = " > ".join(core.masker.mask_line(drv, part) for part in item["text"].split(" > "))
        before = old.get(r["id"])
        since = before["since"] if before and before["status"] == status else now
        if status == "fail" and before and before["status"] == "pass":
            newly.append(r)
        keep.add(r["id"])
        rows.append((r["id"], device_id, d["running_id"], status, json.dumps(detail), since, now))
    with db.tx() as c:
        c.executemany("INSERT OR REPLACE INTO findings(rule_id,device_id,config_id,status,detail,since,checked_at) "
                      "VALUES(?,?,?,?,?,?,?)", rows)  # fmt: skip
        for rid in set(old) - keep:
            c.execute("DELETE FROM findings WHERE rule_id=? AND device_id=?", (rid, device_id))
    return newly


def check_all(core: Core) -> int:
    rules = core.db.all("SELECT * FROM rules WHERE enabled=1")
    ids = [r["id"] for r in core.db.all("SELECT id FROM devices WHERE running_id IS NOT NULL")]
    for i in ids:
        check_device(core, i, rules)
    core.db.run("DELETE FROM findings WHERE rule_id NOT IN (SELECT id FROM rules WHERE enabled=1)")
    return len(ids)
