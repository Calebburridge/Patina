"""Platforms whose config is a list of indented commands. Behaviour follows public CLI documentation."""

from __future__ import annotations

import asyncio
import re
import time
from typing import TYPE_CHECKING

from .console import Closed, Console
from .tree import Node

if TYPE_CHECKING:
    from .device import SimDevice

COMMON_WORDS = """aaa access-list access-group arp banner bfd boot bgp cdp class class-map clock crypto default-gateway
description dhcp dns domain-name duplex enable errdisable exec-timeout feature hostname http interface ip ipv6 key lacp
ldap line lldp logging login mac mac-address mtu name nameserver neighbor network ntp permit deny remark policy-map
port-channel privilege qos radius radius-server redundancy route router router-id service sflow shutdown snmp
snmp-server spanning-tree speed ssh standby storm-control switchport tacacs tacacs-server telnet transport udld
username vlan vrf vtp archive path write-memory password secret channel-group authentication timeout address-family
bandwidth encapsulation server passive-interface area redistribute maximum-paths""".split()


class Cli:
    """One session. State shared between sessions lives on the device."""

    comment = "!"
    neg = "no "
    exit_words = ("exit",)
    indent = 1
    page_len = 24
    more = "--More-- "
    more_erase = "\b" * 9 + " " * 9 + "\b" * 9
    needs_enable = True
    enter_config = ("configure terminal", "conf t")
    leave_config = ("end",)
    save_cmds: tuple[str, ...] = ("write memory", "wr", "write", "copy running-config startup-config")
    show_run: tuple[str, ...] = ("show running-config", "show run")
    show_start: tuple[str, ...] = ("show startup-config", "show start")
    words: set[str] = set()
    sections: tuple[str, ...] = (r"interface \S+", r"vlan \d+$", r"router ", r"line ", r"vrf ", r"class-map ", r"policy-map ")
    nested: tuple[str, ...] = ()
    singles: tuple[str, ...] = (r"hostname", r"description", r"ip address(?! .* secondary)", r"mtu", r"name", r"speed", r"duplex")
    additive: tuple[str, ...] = ()
    login_user = "Username: "
    login_pass = "Password: "
    login_fail = "\n% Login invalid\n\n"

    def __init__(self, dev: SimDevice, con: Console, user: str):
        self.dev, self.con, self.user = dev, con, user
        self.enabled = not self.needs_enable or dev.spec.get("priv15", False)
        self.in_config = False
        self.path: list[Node] = []
        self.length = self.page_len

    # -- text ---------------------------------------------------------------------------

    def prompt(self) -> str:
        h = self.dev.hostname
        if self.in_config:
            return f"{h[:20]}({self.mode_name()})#"
        return h + ("#" if self.enabled else ">")

    def mode_name(self) -> str:
        if not self.path:
            return "config"
        word = self.path[-1].text.split()[0]
        return "config-" + {"interface": "if", "router": "router", "vlan": "vlan", "line": "line"}.get(word, word)

    def invalid(self, line: str) -> str:
        return " " * (len(self.prompt()) + 1) + "^\n% Invalid input detected at '^' marker.\n\n"

    def header(self, node: Node, startup: bool) -> str:
        return ""

    def footer(self) -> str:
        return ""

    def body(self, node: Node) -> str:
        out: list[str] = []
        for k in node.kids:
            self._render(k, 0, out)
            if k.kids:
                out.append(self.comment)
        return "\n".join(out) + "\n"

    def _render(self, n: Node, depth: int, out: list[str]) -> None:
        out.append(" " * (self.indent * depth) + n.text)
        for k in n.kids:
            self._render(k, depth + 1, out)

    def render(self, startup: bool = False) -> str:
        node = self.dev.startup if startup else self.dev.config.root
        return self.header(node, startup) + self.body(node) + self.footer()

    # -- session ------------------------------------------------------------------------

    async def run(self) -> None:
        con, dev = self.con, self.dev
        if dev.spec.get("press_key"):
            con.write("\nHP J9727A 2920-24G Switch\nPress any key to continue")
            await con.key()
            con.write("\n")
        if dev.spec.get("motd"):
            con.write("\n" + dev.spec["motd"] + "\n")
        if dev.fault == "hang":
            while True:
                await con.key()
        while True:
            line = await con.readline(self.prompt() + self.gap)
            if dev.fault == "hang":
                while True:
                    await con.key()
            if line in ("\x03", ""):
                continue
            if line == "\x1a":
                self.leave()
                continue
            if self.in_config:
                await self.config_line(line)
            elif not await self.exec_line(line.strip()):
                return

    gap = ""

    async def exec_line(self, line: str) -> bool:
        con, dev = self.con, self.dev
        low = " ".join(line.lower().split())
        if low in ("exit", "logout", "quit"):
            return False
        if low == "enable" and self.needs_enable:
            for _ in range(3):
                pw = await con.readline("Password: ", echo=False)
                if pw == dev.enable_password and dev.fault != "enable_fail":
                    self.enabled = True
                    break
            else:
                con.write(self.enable_failed())
            return True
        if low == "disable":
            self.enabled = False
            return True
        if self.paging(low):
            return True
        if low in self.show_run or low in self.show_start:
            if not self.enabled:
                con.write(self.invalid(line))
                return True
            await self.dump(self.render(low in self.show_start))
            return True
        if low in self.enter_config and self.enabled:
            self.in_config, self.path = True, []
            con.write(self.entered())
            return True
        if low in self.save_cmds and self.enabled:
            await self.save(low)
            return True
        if low in ("reload", "reboot"):
            ans = await con.readline("Proceed with reload? [confirm]")
            if ans in ("", "y", "yes"):
                dev.reload()
                con.close()
                raise Closed
            return True
        if await self.extra_exec(line, low):
            return True
        out = self.show(low)
        if out is None:
            con.write(self.invalid(line))
        else:
            await self.page(out)
        return True

    def enable_failed(self) -> str:
        return "% Bad secrets\n\n"

    def entered(self) -> str:
        return "Enter configuration commands, one per line.  End with CNTL/Z.\n"

    def paging(self, low: str) -> bool:
        m = re.fullmatch(r"terminal length (\d+)", low)
        if m:
            if self.dev.fault != "pager_stuck":
                self.length = int(m[1])
            return True
        return bool(re.fullmatch(r"terminal width \d+", low))

    async def extra_exec(self, line: str, low: str) -> bool:
        return False

    def show(self, low: str) -> str | None:
        if low == "show clock":
            return time.strftime("%H:%M:%S.000 UTC %a %b %d %Y\n", time.gmtime())
        if low == "show version":
            return self.version()
        m = re.fullmatch(r"ping (\S+)", low)
        if m:
            return f"Sending 5, 100-byte ICMP Echos to {m[1]}, timeout is 2 seconds:\n!!!!!\nSuccess rate is 100 percent (5/5)\n"
        if low in ("show ip interface brief", "show interfaces status", "show vlan", "show interface brief"):
            rows = [f"{k.text.split(None, 1)[1]:<28}{'admin down' if k.find('shutdown') else 'up':<12}"
                    for k in self.dev.config.root.kids if k.text.startswith("interface ")]  # fmt: skip
            return "Interface                   Status\n" + "\n".join(rows) + "\n"
        return None

    def version(self) -> str:
        return ""

    async def dump(self, text: str) -> None:
        """Print a config, or misbehave while doing it."""
        fault, lines = self.dev.fault, text.split("\n")
        self.dev.reads += 1
        if fault == "denied":
            self.con.write("% Authorization failed.\n\n")
        elif fault == "empty":
            self.con.write("\n")
        elif fault == "disconnect":
            await self.con.write_out("\n".join(lines[: len(lines) // 2]))
            self.con.close()
            raise Closed
        elif fault == "stall":
            await self.con.write_out("\n".join(lines[: len(lines) // 2]))
            while True:
                await self.con.key()
        elif fault == "truncate":
            # A device under memory pressure stops part way and returns to the prompt as if all were well.
            part = 0.4 + 0.13 * (self.dev.reads % 4)
            await self.page("\n".join(lines[: int(len(lines) * part)]) + "\n")
        else:
            await self.page(text)

    async def page(self, text: str) -> None:
        if not self.length:
            await self.con.write_out(text)
            return
        lines = text.split("\n")
        i, size = 0, self.length - 1
        while i < len(lines):
            chunk = lines[i : i + size]
            i += size
            await self.con.write_out("\n".join(chunk))
            if i >= len(lines):
                return
            self.con.write("\n" + self.more)
            key = await self.con.key()
            self.con.write(self.more_erase)
            if key in "qQ\x03":
                self.con.write("\n")
                return
            size = 1 if key in "\r\n" else self.length - 1

    async def save(self, low: str) -> None:
        if self.dev.fault == "save_fail":
            self.con.write("startup-config file open failed (No space left on device)\n")
            return
        self.con.write("Building configuration...\n")
        await asyncio.sleep(0.05)
        self.dev.save()
        self.con.write("[OK]\n")

    # -- config mode ---------------------------------------------------------------------

    def leave(self) -> None:
        self.in_config, self.path = False, []

    def at_top(self, line: str) -> bool:
        return any(re.match(p, line) for p in self.sections)

    async def config_line(self, raw: str) -> None:
        dev, con = self.dev, self.con
        line = " ".join(raw.split()) if not raw.lstrip().startswith(("banner", "header")) else raw.strip()
        if not line or line.startswith(self.comment):
            return
        low = line.lower()
        if low in self.leave_config:
            self.leave()
            return
        if low in self.exit_words:
            if self.path:
                self.path.pop()
            else:
                self.leave()
            return
        if low.startswith("do "):
            await self.exec_line(line[3:])
            return
        if await self.extra_config(line, low):
            return
        negate = line.startswith(self.neg)
        body = line[len(self.neg):] if negate else line
        if not negate and re.match(r"(banner|header) \S+ (\^C|\S)", body):
            body = await self.read_banner(body)
        problem = self.check(body, negate)
        if problem:
            con.write(problem)
            return
        dev.changed_by = self.user
        self.apply(body, negate)
        dev.on_config_change()

    async def extra_config(self, line: str, low: str) -> bool:
        return False

    async def read_banner(self, body: str) -> str:
        m = re.match(r"(?:banner|header) \S+ (\^C|\S)", body)
        assert m
        if m[1] in body[m.end():]:
            return body
        self.con.write(f"Enter TEXT message.  End with the character '{m[1]}'.\n")
        while True:
            ln = await self.con.readline()
            body += "\n" + ln
            if m[1] in ln or ln in ("\x03", "\x1a"):
                return body

    def check(self, body: str, negate: bool) -> str | None:
        """Reject what a real parser would reject: unknown words and impossible values."""
        word = body.split()[0]
        known = word in COMMON_WORDS or word in self.words or word.isdigit()
        if not known or "bogus" in body:
            return self.invalid(body)
        m = re.match(r"(?:ip address) (\d+\.\d+\.\d+\.\d+)", body)
        if m and any(int(o) > 255 for o in m[1].split(".")):
            return self.invalid(body)
        m = re.match(r"vlan (\d+)$", body)
        if m and not 1 <= int(m[1]) <= 4094:
            return self.invalid(body)
        if body == "description" and not negate:
            return self.incomplete()
        return None

    def incomplete(self) -> str:
        return "% Incomplete command.\n\n"

    def apply(self, body: str, negate: bool) -> None:
        cfg = self.dev.config
        if self.path and (self.at_top(body) or self.top_only(body)) and not self.is_nested(body):
            self.path = []
        parent = self.path[-1] if self.path else cfg.root
        if negate:
            self.remove(parent, body)
            return
        # "no X" stored in the config is cancelled by "X".
        opposite = parent.find(self.neg + body)
        if opposite:
            parent.kids.remove(opposite)
        existing = parent.find(body)
        opens = (not self.path and self.at_top(body)) or self.is_nested(body)
        if existing:
            if opens:
                self.path.append(existing)
            return
        node = Node(body)
        for pattern in self.singles:
            m = re.match(pattern + r"\b", body)
            if m:
                same = [k for k in parent.kids if re.match(pattern + r"\b", k.text) and k.text.startswith(m[0])]
                if same:
                    pos = parent.kids.index(same[0])
                    for k in same:
                        parent.kids.remove(k)
                    parent.kids.insert(pos, node)
                    return
                break
        self.insert(parent, node)
        if opens:
            self.path.append(node)

    def insert(self, parent: Node, node: Node) -> None:
        self.dev.config.insert(parent, node)

    def top_only(self, body: str) -> bool:
        return body.split()[0] in ("hostname", "ntp", "snmp-server", "logging", "username", "enable", "banner", "sysname")

    def is_nested(self, body: str) -> bool:
        return bool(self.path) and any(re.match(p, body) for p in self.nested)

    def remove(self, parent: Node, body: str) -> None:
        hits = [k for k in parent.kids if k.text == body]
        if not hits:
            hits = [k for k in parent.kids if k.text.startswith(body + " ") or k.text.startswith(body + "\n")]
        if not hits and body.split()[0] in ("banner", "header"):
            hits = [k for k in parent.kids if k.text.startswith(" ".join(body.split()[:2]))]
        for k in hits:
            parent.kids.remove(k)
        if not hits and body in ("shutdown", "ip http server", "ip http secure-server"):
            if body != "shutdown" and not parent.find(self.neg + body):
                self.insert(parent, Node(self.neg + body))


class Ios(Cli):
    words = {"control-plane", "wlan", "wireless", "ap", "security", "client", "radio", "session-timeout", "parameter",
             "no-shutdown", "license", "diagnostic", "memory", "call-home", "flow", "match", "set", "route-map",
             "maximum", "notify", "log", "logout-warning", "ntp", "subnets", "stopbits", "certificate", "bridge",
             "power", "multicast", "monitor", "event", "action", "central", "accounting-list", "10", "udp-port"}  # fmt: skip
    sections = (*Cli.sections, r"ip access-list ", r"archive$", r"crypto pki", r"aaa group ", r"wlan \S+ \d+", r"wlan policy ",
                r"wireless profile ", r"wireless tag ", r"ap \S+\.\S+\.\S+", r"control-plane$", r"route-map ",
                r"redundancy$", r"flow ", r"radius server ", r"tacacs server ", r"ip vrf ", r"ip dhcp pool ")  # fmt: skip
    nested = (r"address-family ", r"log config$", r"class \S+")
    singles = (*Cli.singles, r"switchport mode", r"switchport access vlan", r"switchport voice vlan",
               r"switchport trunk native vlan", r"switchport trunk allowed vlan(?! add)", r"enable secret",
               r"username \S+", r"ip domain[ -]name", r"ip default-gateway", r"banner \S+", r"exec-timeout",
               r"transport input", r"logging buffered", r"logging trap", r"snmp-server location",
               r"snmp-server contact", r"clock timezone", r"spanning-tree mode", r"maximum")  # fmt: skip

    def header(self, node, startup):
        size = len(self.body(node))
        stamp = time.strftime("%H:%M:%S UTC %a %b %d %Y", time.gmtime(self.dev.changed_at))
        nv = time.strftime("%H:%M:%S UTC %a %b %d %Y", time.gmtime(self.dev.saved_at))
        head = (f"Using {size} out of 524288 bytes\n" if startup
                else f"Building configuration...\n\nCurrent configuration : {size} bytes\n")  # fmt: skip
        clock = "" if startup or not self.dev.spec.get("legacy") else f"ntp clock-period {36028000 + self.dev.reads}\n"
        return head + (f"!\n! Last configuration change at {stamp} by {self.dev.changed_by}\n"
                       f"! NVRAM config last updated at {nv} by {self.dev.changed_by}\n!\n{clock}")  # fmt: skip

    def footer(self):
        return "end\n\n"

    def version(self):
        d = self.dev
        if d.platform == "iosxe":
            return (f"Cisco IOS XE Software, Version {d.version}\nCisco IOS Software [Dublin], {d.model} Software, "
                    f"Version {d.version}, RELEASE SOFTWARE (fc3)\n\n{d.hostname} uptime is 41 weeks, 2 days\n\n"
                    f"cisco {d.model} (VXE) processor (revision VXE) with 2028465K/3075K bytes of memory.\n"
                    f"Processor board ID {d.serial}\n")  # fmt: skip
        return (f"Cisco IOS Software, {d.model.split('-')[1]} Software, Version {d.version}, RELEASE SOFTWARE (fc1)\n\n"
                f"{d.hostname} uptime is 2 years, 11 weeks\n\ncisco {d.model} (PowerPC405) processor (revision V02) "
                f"with 131072K bytes of memory.\nProcessor board ID {d.serial}\n")  # fmt: skip

    async def extra_exec(self, line, low):
        d = self.dev
        m = re.fullmatch(r"(?:configure terminal|conf t) revert timer (\d+)", low)
        if m and self.enabled:
            archive = d.config.root.find("archive")
            if not archive or not any(k.text.startswith("path") for k in archive.kids):
                self.con.write("% Rollback Confirmed Change: archive must be configured first\n")
                return True
            self.con.write("Rollback Confirmed Change: Backing up current running config to flash:cfg-1\n\n")
            d.arm_revert(int(m[1]))
            self.in_config, self.path = True, []
            self.con.write(self.entered())
            return True
        if low == "configure confirm" and self.enabled:
            self.con.write("" if d.confirm() else "%No Rollback Confirmed Change pending\n")
            return True
        if low == "configure revert now" and self.enabled:
            if d.pending:
                d.revert()
                self.con.write("Rollback Confirmed Change: Rolling to: flash:cfg-1\n\nTotal number of passes: 1\n"
                               "Rollback Done\n\n")  # fmt: skip
            else:
                self.con.write("%No Rollback Confirmed Change pending\n")
            return True
        return False


class Nxos(Cli):
    needs_enable = False
    indent = 2
    comment = "!"
    save_cmds = ("copy running-config startup-config", "copy run start")
    words = {"vpc", "peer-keepalive", "peer-switch", "role", "vdc", "limit-resource", "copp", "system", "rmon",
             "ngoam", "nv", "fabric", "cli", "10", "track", "delay", "auto-recovery"}  # fmt: skip
    sections = (*Cli.sections, r"vpc domain ", r"ip access-list ", r"vrf context ", r"vdc ", r"feature-set ")
    nested = (r"address-family ",)
    singles = (*Cli.singles, r"switchport mode", r"switchport access vlan", r"switchport trunk native vlan",
               r"switchport trunk allowed vlan(?! add)", r"username \S+", r"ip domain-name", r"banner motd",
               r"exec-timeout", r"spanning-tree mode", r"snmp-server location", r"snmp-server contact")  # fmt: skip

    def __init__(self, dev, con, user):
        super().__init__(dev, con, user)

    gap = " "

    def invalid(self, line):
        return " " * 12 + "^\n% Invalid command at '^' marker.\n"

    def incomplete(self):
        return "% Incomplete command at '^' marker.\n"

    def top_only(self, body):
        return super().top_only(body) or body.split()[0] == "feature"

    def header(self, node, startup):
        now = time.strftime("%a %b %d %H:%M:%S %Y")
        done = time.strftime("%a %b %d %H:%M:%S %Y", time.gmtime(self.dev.saved_at if startup else self.dev.changed_at))
        what = "Startup configuration last saved" if startup else "Running configuration last done"
        return f"\n!Command: show {'startup' if startup else 'running'}-config\n!{what} at: {done}\n!Time: {now}\n\n"

    def version(self):
        d = self.dev
        return (f"Cisco Nexus Operating System (NX-OS) Software\n\nSoftware\n  NXOS: version {d.version}\n\n"
                f"Hardware\n  cisco {d.model} Chassis\n  Processor Board ID {d.serial}\n\n  Device name: {d.hostname}\n")

    async def save(self, low):
        if self.dev.fault == "save_fail":
            self.con.write("Configuration update aborted: request was aborted\n")
            return
        for pct in (10, 60, 100):
            self.con.write(f"\r[{'#' * (pct // 5):<20}] {pct:>3}%")
            await asyncio.sleep(0.02)
        self.dev.save()
        self.con.write("\nCopy complete, now saving to disk (please wait)...\nCopy complete.\n")

    async def extra_exec(self, line, low):
        d = self.dev
        m = re.fullmatch(r"(no )?checkpoint (\S+)", line)
        if m:
            if m[1]:
                self.con.write("" if d.checkpoints.pop(m[2], None) else "ERROR: checkpoint does not exist\n")
            else:
                d.checkpoints[m[2]] = d.config.snapshot()
                self.con.write("....Done\n")
            return True
        m = re.fullmatch(r"rollback running-config checkpoint (\S+)", line)
        if m:
            if m[1] not in d.checkpoints:
                self.con.write("ERROR: Checkpoint name does not exist\n")
            else:
                d.config.root = d.checkpoints[m[1]].copy()
                d.on_revert()
                self.con.write("Note: Applying config parallelly may fail Rollback verification\n"
                               "Collecting Running-Config\n#Generating Rollback Patch\nExecuting Rollback Patch\n"
                               "Generating Running-config for verification\nVerification is Successful.\n\n"
                               "Rollback completed successfully.\n\n")  # fmt: skip
            return True
        return False


class Asa(Cli):
    more = "<--- More --->"
    more_erase = "\r              \r"
    show_run = ("show running-config", "show run", "more system:running-config")
    show_start = ("show startup-config", "more nvram:startup-config")
    words = {"nameif", "security-level", "object", "object-group", "host", "subnet", "nat", "global", "static", "passwd",
             "names", "pager", "monitor-interface", "icmp", "asdm", "dynamic-access-policy-record", "threat-detection",
             "tunnel-group", "group-policy", "webvpn", "failover", "same-security-traffic", "inspect", "parameters",
             "management-only", "console", "ikev1", "ikev2", "prompt", "service-policy", "match", "ldap-login-password",
             "management-access", "vpn-tunnel-protocol", "user-identity", "network-object", "port-object"}  # fmt: skip
    sections = (r"interface \S+", r"object ", r"object-group ", r"tunnel-group \S+ \S+-attributes", r"group-policy \S+ attributes",
                r"class-map ", r"policy-map ", r"aaa-server \S+ \(", r"crypto ikev\d policy")  # fmt: skip
    nested = (r"class \S+", r"parameters$")
    singles = (r"hostname", r"domain-name", r"description", r"nameif", r"security-level", r"ip address", r"enable password",
               r"passwd", r"username \S+", r"ssh timeout", r"telnet timeout", r"logging buffered", r"logging trap",
               r"speed", r"duplex", r"mtu \S+")  # fmt: skip

    gap = " "

    def invalid(self, line):
        return " " * 10 + "^\nERROR: % Invalid input detected at '^' marker.\n"

    def incomplete(self):
        return "ERROR: % Incomplete command\n"

    def enable_failed(self):
        return "Invalid password\nAccess denied.\n"

    def entered(self):
        return ""

    def paging(self, low):
        m = re.fullmatch(r"terminal pager(?: lines)? (\d+)", low)
        if m and self.dev.fault != "pager_stuck":
            self.length = int(m[1])
        return bool(m)

    def header(self, node, startup):
        d = self.dev
        stamp = time.strftime("%H:%M:%S.000 UTC %a %b %d %Y", time.gmtime(d.saved_at))
        saved = f": Written by {d.changed_by} at {stamp}\n" if startup else ""
        return (f": Saved\n{saved}\n: \n: Serial Number: {d.serial}\n: Hardware:   {d.model}, 4096 MB RAM, CPU Atom "
                f"C2000 series 1250 MHz\n:\nASA Version {d.version}\n!\n")  # fmt: skip

    def footer(self):
        return f"Cryptochecksum:{abs(hash((self.dev.changed_at, self.dev.reads))):032x}\n: end\n"

    def version(self):
        d = self.dev
        return (f"\nCisco Adaptive Security Appliance Software Version {d.version}\n\n{d.hostname} up 211 days\n\n"
                f"Hardware:   {d.model}, 4096 MB RAM, CPU Atom C2000\n\nSerial Number: {d.serial}\n")

    async def save(self, low):
        if self.dev.fault == "save_fail":
            self.con.write("Building configuration...\n%Error writing nvram:/startup-config (No space left on device)\n")
            return
        self.con.write("Building configuration...\nCryptochecksum: 0a1b2c3d 4e5f6071 8293a4b5 c6d7e8f9\n\n")
        self.dev.save()
        self.con.write("9214 bytes copied in 0.60 secs\n[OK]\n")

    async def extra_exec(self, line, low):
        if low == "show running-config":
            text = re.sub(r"(pre-shared-key|key) \S+", r"\1 *****", self.render())
            await self.dump(text)
            return True
        return False

    async def extra_config(self, line, low):
        m = re.match(r"(access-list \S+) line (\d+) (.*)", line)
        if m:
            root = self.dev.config.root
            same = [k for k in root.kids if k.text.startswith(m[1] + " ")]
            node = Node(f"{m[1]} {m[3]}")
            pos = int(m[2]) - 1
            if pos < len(same):
                root.kids.insert(root.kids.index(same[pos]), node)
            elif same:
                root.kids.insert(root.kids.index(same[-1]) + 1, node)
            else:
                self.dev.config.insert(root, node)
            self.dev.on_config_change()
            return True
        return False


class AosCx(Cli):
    needs_enable = False
    indent = 4
    gap = " "
    more = "-- MORE --, next page: Space, next line: Enter, quit: q"
    more_erase = "\r" + " " * 56 + "\r"
    save_cmds = ("copy running-config startup-config", "write memory")
    words = {"user", "routing", "vsx", "lag", "https-server", "system", "apply", "loop-protect", "aruba-central",
             "session-timeout", "timezone", "ssh", "trunk", "inter-switch-link", "role", "keepalive", "port-access",
             "active-gateway", "snmpv3", "10", "no-routing", "ntp"}  # fmt: skip
    sections = (r"interface ", r"vlan \d+$", r"router ", r"vsx$", r"access-list ", r"port-access role ", r"evpn$", r"vrf ")
    nested = (r"address-family ",)
    singles = (r"hostname", r"description", r"ip address", r"name", r"mtu", r"vlan access", r"vlan trunk native",
               r"timezone", r"snmp-server system-\S+", r"session-timeout", r"banner \S+", r"user \S+")  # fmt: skip

    def mode_name(self):
        if self.path and self.path[-1].text.startswith("interface vlan"):
            return "config-if-vlan"
        if self.path and self.path[-1].text.startswith("vlan"):
            return "config-vlan-" + self.path[-1].text.split()[1]
        return super().mode_name()

    def is_nested(self, body):
        return False

    def at_top(self, line):
        # "vlan access 10" and "vlan trunk ..." are interface commands, not VLAN sections.
        return any(re.match(p, line) for p in self.sections)

    def entered(self):
        return ""

    def paging(self, low):
        if low == "no page":
            if self.dev.fault != "pager_stuck":
                self.length = 0
            return True
        return False

    def invalid(self, line):
        return f"Invalid input: {line.split()[-1]}\n"

    def incomplete(self):
        return "% Command incomplete.\n"

    def header(self, node, startup):
        d = self.dev
        return (f"{'Startup' if startup else 'Current'} configuration:\n!\n!Version ArubaOS-CX {d.version}\n"
                f"!export-password: default\n")  # fmt: skip

    def show(self, low):
        d = self.dev
        if low == "show system":
            return (f"Hostname               : {d.hostname}\nSystem Description     : {d.version}\n"
                    f"Product Name           : {d.model}\nChassis Serial Nbr     : {d.serial}\n"
                    f"ArubaOS-CX Version     : {d.version}\n")  # fmt: skip
        return super().show(low)

    def version(self):
        return ("-----------------------------------------------------------------------------\nArubaOS-CX\n"
                f"(c) Copyright 2017-2026 Hewlett Packard Enterprise Development LP\nVersion      : {self.dev.version}\n")

    async def save(self, low):
        if self.dev.fault == "save_fail":
            self.con.write("Copying configuration: [Failed]\n")
            return
        self.dev.save()
        self.con.write("Copying configuration: [Success]\n")

    async def extra_exec(self, line, low):
        m = re.fullmatch(r"checkpoint auto (\d+)", low)
        if m:
            self.dev.arm_revert(int(m[1]))
            self.con.write(f"Auto checkpoint started. Run 'checkpoint auto confirm' within {m[1]} minutes.\n")
            return True
        if low == "checkpoint auto confirm":
            self.con.write("Checkpoint confirmed.\n" if self.dev.confirm() else "Error: no auto checkpoint is active\n")
            return True
        return False


class AosS(Cli):
    needs_enable = True
    indent = 3
    gap = " "
    comment = ";"
    more = "-- MORE --, next page: Space, next line: Enter, quit: Control-C"
    more_erase = "\x1b[2K\r"
    show_run = ("show running-config", "show run", "write terminal")
    show_start = ("show config",)
    enter_config = ("configure terminal", "configure", "conf t")
    save_cmds = ("write memory", "save")
    words = {"untagged", "tagged", "module", "trunk", "console", "web-management", "include-credentials", "time", "sntp",
             "timesync", "jumbo", "power-over-ethernet", "primary-vlan", "speed-duplex", "disable", "oobm", "exit",
             "snmpv3", "management-vlan", "dhcp-snooping"}  # fmt: skip
    sections = (r"interface \S+", r"vlan \d+$", r"oobm$", r"router ")
    singles = (r"hostname", r"name", r"ip address", r"ip default-gateway", r"snmp-server location",
               r"snmp-server contact", r"password \S+", r"time timezone", r"speed-duplex", r"console idle-timeout")  # fmt: skip

    def mode_name(self):
        if not self.path:
            return "config"
        word, arg = (self.path[-1].text.split() + [""])[:2]
        return f"vlan-{arg}" if word == "vlan" else f"eth-{arg}" if word == "interface" else word

    def entered(self):
        return ""

    def enable_failed(self):
        return "Invalid password\n"

    def paging(self, low):
        if low == "no page":
            if self.dev.fault != "pager_stuck":
                self.length = 0
            return True
        return low.startswith("terminal width")

    def invalid(self, line):
        return f"Invalid input: {line.split()[0]}\n"

    def incomplete(self):
        return "Incomplete input: description\n"

    def body(self, node):
        out = []
        for k in node.kids:
            self._render(k, 0, out)
            if k.kids:
                out.append("   exit")
        return "\n".join(out) + "\n"

    def header(self, node, startup):
        d = self.dev
        top = "Startup configuration: 23\n" if startup else "Running configuration:\n"
        return f"\n{top}\n; {d.model} Configuration Editor; Created on release #{d.version}\n; Ver #14:6f.6f.f8.1d.9b:91\n"

    def show(self, low):
        d = self.dev
        if low == "show system":
            return (f"\n Status and Counters - General System Information\n\n  System Name        : {d.hostname}\n"
                    f"  Software revision  : {d.version}        Base MAC Addr      : 40a8f0-9e1a00\n"
                    f"  ROM Version        : WB.16.03           Serial Number      : {d.serial}\n")  # fmt: skip
        return super().show(low)

    def version(self):
        return (f"\nImage stamp:    /ws/swbuildm/rel_yakima/code/build/anm(swbuildm)\n                {self.dev.version}\n"
                "Boot Image:     Primary\n")

    async def save(self, low):
        if self.dev.fault == "save_fail":
            self.con.write("Unable to save configuration: flash is full\n")
            return
        self.dev.save()


class Comware(Cli):
    needs_enable = False
    comment = "#"
    neg = "undo "
    exit_words = ("quit",)
    leave_config = ("return",)
    enter_config = ("system-view", "sys")
    more = "  ---- More ----"
    more_erase = "\x1b[16D" + " " * 16 + "\x1b[16D"
    show_run = ("display current-configuration", "dis cur")
    show_start = ("display saved-configuration",)
    save_cmds = ("save force",)
    words = {"sysname", "irf", "local-user", "authorization-attribute", "service-type", "port", "undo", "header",
             "info-center", "ntp-service", "snmp-agent", "domain", "scheme", "stp", "super", "user-interface",
             "user-role", "authentication-mode", "idle-timeout", "public-key", "version", "irf-port", "ospf", "acl",
             "rule", "port-security", "hwtacacs", "undo-shutdown", "protocol", "link-aggregation", "return",
             "primary", "secondary"}  # fmt: skip
    sections = (r"interface \S+", r"vlan \d+$", r"line ", r"user-interface ", r"local-user ", r"domain ", r"ospf \d+",
                r"acl ", r"irf-port ", r"hwtacacs scheme", r"radius scheme")  # fmt: skip
    nested = (r"area ",)
    singles = (r"sysname", r"description", r"ip address", r"name", r"port access vlan", r"port link-type",
               r"port trunk pvid", r"mtu", r"idle-timeout", r"password", r"super password",
               r"snmp-agent sys-info \S+", r"header \S+")  # fmt: skip

    def prompt(self):
        h = self.dev.hostname
        if not self.in_config:
            return f"<{h}>"
        if not self.path:
            return f"[{h}]"
        words = self.path[-1].text.split()
        return f"[{h}-{words[1] if words[0] == 'interface' else ''.join(words[:2])}]"

    def entered(self):
        return "System View: return to User View with Ctrl+Z.\n"

    def paging(self, low):
        if low == "screen-length disable":
            if self.dev.fault != "pager_stuck":
                self.length = 0
            return True
        return False

    def invalid(self, line):
        return " " * 9 + "^\n % Unrecognized command found at '^' position.\n"

    def incomplete(self):
        return " % Incomplete command found at '^' position.\n"

    def body(self, node):
        out = ["#", f" version {self.dev.version}"]
        for k in node.kids:
            out.append("#")
            if k.kids or self.at_top(k.text):
                self._render(k, 0, out)
            else:
                out.append(" " + k.text)
        return "\n".join([*out, "#"]) + "\n"

    def footer(self):
        return "return\n"

    def show(self, low):
        if low == "display version":
            return self.version()
        if low.startswith("display"):
            return super().show("show ip interface brief") if low == "display interface brief" else None
        return None

    def version(self):
        d = self.dev
        return (f"HPE Comware Software, Version {d.version.split(',')[0]}, Release 3507\nCopyright (c) 2010-2026 Hewlett Packard "
                f"Enterprise Development LP\nHPE {d.model} uptime is 28 weeks, 1 day\n")  # fmt: skip

    async def save(self, low):
        self.con.write("Validating file. Please wait...\n")
        if self.dev.fault == "save_fail":
            self.con.write("Error: No enough space on the device.\n")
            return
        self.dev.save()
        self.con.write("Configuration is saved to flash successfully.\n")

    async def extra_config(self, line, low):
        d = self.dev
        m = re.fullmatch(r"configuration commit delay (\d+)", low)
        if m:
            d.arm_revert(int(m[1]))
            return True
        if low == "configuration commit":
            if not d.confirm():
                self.con.write("No configuration commit delay is in effect.\n")
            return True
        return False


class Os10(Cli):
    needs_enable = False
    gap = " "
    more = "--More--"
    more_erase = "\r        \r"
    save_cmds = ("write memory", "copy running-configuration startup-configuration")
    show_run = ("show running-configuration",)
    show_start = ("show startup-configuration",)
    words = {"system-user", "iscsi", "vlt-domain", "discovery-interface", "peer-routing", "backup", "vlt-mac",
             "dcbx", "support-assist", "no-switchport", "10", "telemetry", "eula-consent", "rest"}  # fmt: skip
    sections = (*Cli.sections, r"vlt-domain ", r"ip access-list ")
    singles = (*Cli.singles, r"switchport mode", r"switchport access vlan", r"username \S+", r"exec-timeout",
               r"clock timezone", r"banner \S+")  # fmt: skip

    def __init__(self, dev, con, user):
        super().__init__(dev, con, user)
        self.txn = False

    def at_top(self, line):
        return any(re.match(p, line) for p in self.sections)

    def entered(self):
        return ""

    def invalid(self, line):
        return "% Error: Unrecognized command.\n"

    def incomplete(self):
        return "% Error: Incomplete command.\n"

    def header(self, node, startup):
        d = self.dev
        stamp = time.strftime("%b  %d %H:%M:%S %Y", time.gmtime(d.saved_at if startup else d.changed_at))
        return f"! Version {d.version}\n! Last configuration change at {stamp}\n!\n"

    def version(self):
        d = self.dev
        return (f"Dell SmartFabric OS10 Enterprise\nCopyright (c) 1999-2026 by Dell Inc. All Rights Reserved.\n"
                f"OS Version: {d.version}\nBuild Version: {d.version}.79\nSystem Type: {d.model}\n"
                "Architecture: x86_64\nUp Time: 4 weeks 1 day 02:11:09\n")  # fmt: skip

    async def save(self, low):
        if self.dev.fault == "save_fail":
            self.con.write("% Error: Unable to write startup configuration\n")
            return
        self.dev.save()

    async def extra_exec(self, line, low):
        d = self.dev
        if low == "start transaction":
            d.candidate = d.config.snapshot()
            self.txn = True
            return True
        if low == "commit":
            if d.candidate is None:
                self.con.write("% Error: No transaction in progress\n")
            elif d.fault == "commit_fail":
                self.con.write("% Error: Commit failed: resource unavailable\n")
            else:
                d.config.root, d.candidate, self.txn = d.candidate, None, False
                d.on_config_change()
            return True
        if low == "discard":
            d.candidate, self.txn = None, False
            return True
        return False

    def apply(self, body, negate):
        """In a transaction, edits go to the candidate and the running config stays as it is."""
        d = self.dev
        if self.txn and d.candidate is not None:
            live, d.config.root = d.config.root, d.candidate
            try:
                super().apply(body, negate)
            finally:
                d.candidate, d.config.root = d.config.root, live
        else:
            super().apply(body, negate)


class Os9(Cli):
    more = "--More--"
    more_erase = "\r        \r"
    enter_config = ("configure", "configure terminal", "conf")
    words = {"stack-unit", "tagged", "untagged", "portmode", "no-shutdown", "hybrid", "port-channel-protocol",
             "ip-ssh", "management", "10", "reload-type", "seq", "protocol"}  # fmt: skip
    sections = (r"interface \S+", r"router ", r"line ", r"ip access-list ", r"protocol \S+", r"vrf ")
    singles = (*Cli.singles, r"enable password", r"enable secret", r"username \S+", r"exec-timeout", r"banner \S+",
               r"clock timezone")  # fmt: skip

    def mode_name(self):
        if not self.path:
            return "conf"
        w = self.path[-1].text.split()
        if w[0] == "interface":
            short = {"TenGigabitEthernet": "te", "Vlan": "vl", "ManagementEthernet": "ma", "fortyGigE": "fo"}.get(w[1], "if")
            return f"conf-if-{short}-{w[2] if len(w) > 2 else ''}"
        return "conf-" + w[0]

    def entered(self):
        return ""

    def enable_failed(self):
        return "% Error: Access denied.\n"

    def invalid(self, line):
        return " " * 6 + '^\n% Error: Invalid input at "^" marker.\n'

    def incomplete(self):
        return "% Error: Incomplete command.\n"

    def header(self, node, startup):
        d = self.dev
        stamp = time.strftime("%a %b %d %H:%M:%S %Y", time.gmtime(d.saved_at if startup else d.changed_at))
        top = "" if startup else "Current Configuration ...\n"
        return (f"{top}! Version {d.version}\n! Last configuration change at {stamp} by {d.changed_by}\n"
                f"! Startup-config last updated at {time.strftime('%a %b %d %H:%M:%S %Y', time.gmtime(d.saved_at))} "
                f"by {d.changed_by}\n!\n")  # fmt: skip

    def footer(self):
        return "end\n"

    def version(self):
        d = self.dev
        return (f"Dell Real Time Operating System Software\nDell Operating System Version:  2.0\n"
                f"Dell Application Software Version:  {d.version}\nCopyright (c) 1999-2026 by Dell Inc.\n"
                f"System Type: {d.model}\nDell Networking OS uptime is 3 week(s)\n")  # fmt: skip

    async def save(self, low):
        if self.dev.fault == "save_fail":
            self.con.write("% Error: Flash write failed\n")
            return
        self.dev.save()
        self.con.write("!\nSynchronizing data to peer stack-unit\n!!!!\n")
