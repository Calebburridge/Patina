"""Junos: a candidate config, commit, commit check and commit confirmed."""

from __future__ import annotations

import re
import time

from .console import Closed
from .indent_cli import Cli
from .tree import Node

# Containers named by two words, and leaves that hold one value. A small part of the real schema.
TWO = {"unit", "family", "group", "user", "policy-statement", "term", "filter", "area", "pool", "host", "file", "class",
       "community", "neighbor", "route", "interface"}  # fmt: skip
SINGLE = {"host-name", "description", "vlan-id", "domain-name", "root-authentication", "encrypted-password", "local-as",
          "peer-as", "time-zone", "location", "contact", "mtu", "class", "uid", "next-hop", "authorization", "type",
          "l3-interface", "message", "interface-mode", "native-vlan-id", "protocol-version", "authentication-key"}  # fmt: skip
TOP = {"version", "system", "chassis", "interfaces", "snmp", "routing-options", "protocols", "policy-options", "security",
       "firewall", "vlans", "access", "event-options", "forwarding-options", "groups", "apply-groups", "class-of-service",
       "routing-instances", "switch-options"}  # fmt: skip


def parse(text: str) -> tuple[Node, list[str]]:
    root = Node("")
    stack, errors = [root], []
    for n, raw in enumerate(text.split("\n"), 1):
        ln = re.sub(r"\s*(?:##.*|/\*.*?\*/)\s*$", "", raw).strip()
        if not ln or ln.startswith("#"):
            continue
        if ln == "}":
            if len(stack) == 1:
                errors.append(f"terminal:{n}:(0) syntax error: }}")
            else:
                stack.pop()
        elif ln.endswith("{"):
            node = Node(ln[:-1].strip())
            stack[-1].kids.append(node)
            stack.append(node)
        elif ln.endswith(";"):
            stack[-1].kids.append(Node(ln))
        else:
            errors.append(f"terminal:{n}:({len(ln)}) syntax error: {ln[:40]}")
    if len(stack) > 1:
        errors.append("terminal: missing closing brace")
    return root, errors


def render(node: Node, depth: int = 0) -> str:
    out = []
    for k in node.kids:
        pad = "    " * depth
        if k.text.endswith(";"):
            secret = " ## SECRET-DATA" if re.search(r'(?:password|key|secret) "', k.text) else ""
            out.append(pad + k.text + secret + "\n")
        else:
            out.append(f"{pad}{k.text} {{\n{render(k, depth + 1)}{pad}}}\n")
    return "".join(out)


def flatten(node: Node, path: str = "") -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for k in node.kids:
        if k.text.endswith(";"):
            out.setdefault(path, []).append(k.text)
        else:
            out.update(flatten(k, f"{path} {k.text}"))
    return out


def compare(old: Node, new: Node) -> str:
    a, b = flatten(old), flatten(new)
    out = []
    for path in [*a, *[p for p in b if p not in a]]:
        gone = [x for x in a.get(path, []) if x not in b.get(path, [])]
        came = [x for x in b.get(path, []) if x not in a.get(path, [])]
        if gone or came:
            out += [f"[edit{path}]", *[f"-   {x}" for x in gone], *[f"+   {x}" for x in came]]
    return "\n".join(out) + ("\n" if out else "")


class Junos(Cli):
    needs_enable = False
    gap = " "
    more = "---(more)---"
    more_erase = "\r            \r"
    login_user = "login: "
    login_pass = "Password:"
    login_fail = "\nLogin incorrect\n"

    def prompt(self):
        base = f"{self.user}@{self.dev.hostname}"
        return f"\n[edit]\n{base}#" if self.in_config else f"{base}>"

    def invalid(self, line):
        return " " * 10 + "^\nunknown command.\n"

    def paging(self, low):
        if low == "set cli screen-length 0":
            if self.dev.fault != "pager_stuck":
                self.length = 0
            self.con.write("Screen length set to 0\n")
            return True
        if low.startswith("set cli "):
            self.con.write("\n")
            return True
        return False

    def render(self, startup=False):
        d = self.dev
        stamp = time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime(d.changed_at))
        return f"## Last commit: {stamp} by {d.changed_by}\n" + render(d.config.root)

    def version(self):
        d = self.dev
        return (f"Hostname: {d.hostname}\nModel: {d.model}\nJunos: {d.version}\nJUNOS OS Kernel 64-bit  [20260114]\n")

    async def exec_line(self, line):
        d, con = self.dev, self.con
        low = " ".join(line.lower().split()).replace(" | no-more", "")
        if low in ("exit", "quit"):
            return False
        if self.paging(low):
            return True
        if low == "show configuration":
            await self.dump(self.render() + "\n")
        elif low in ("configure", "configure exclusive", "edit"):
            if d.locked_by is not None and d.locked_by is not self:
                con.write("error: configuration database locked by:\n  admin terminal p0 (pid 4411) on since 2026\n"
                          "      exclusive\n")  # fmt: skip
                return True
            if low.endswith("exclusive"):
                d.locked_by = self
                con.write("warning: uncommitted changes will be discarded on exit\n")
            con.write("Entering configuration mode\n")
            d.candidate = d.config.snapshot()
            self.in_config = True
        elif low == "show version":
            await self.page(self.version())
        elif low.startswith("request system reboot"):
            ans = await con.readline("Reboot the system ? [yes,no] (no) ")
            if ans == "yes":
                d.reload()
                con.close()
                raise Closed
        else:
            out = self.show(low)
            con.write(out if out is not None else self.invalid(line))
        return True

    async def config_line(self, raw):
        d, con = self.dev, self.con
        line = raw.strip()
        low = " ".join(line.lower().split())
        assert d.candidate is not None
        if low in ("exit", "exit configuration-mode", "quit"):
            if d.locked_by is self:
                d.locked_by = None
            self.in_config = False
            con.write("Exiting configuration mode\n\n")
        elif low.startswith("run "):
            await self.exec_line(line[4:])
        elif low == "show | compare":
            con.write(compare(d.config.root, d.candidate))
        elif low == "rollback 0":
            d.candidate = d.config.snapshot()
            con.write("load complete\n")
        elif low == "commit check":
            bad = self.semantic(d.candidate)
            con.write(bad + "error: configuration check-out failed\n" if bad else "configuration check succeeds\n")
        elif low == "commit" or re.fullmatch(r"commit confirmed( \d+)?", low):
            await self.commit(low)
        elif low == "load override terminal":
            con.write("[Type ^D at a new line to end input]\n")
            lines = []
            while True:
                ln = await con.readline()
                if ln in ("\x04", "\x03"):
                    break
                lines.append(ln)
            node, errors = parse("\n".join(lines))
            con.write("\n")
            if errors:
                con.write("\n".join(errors) + f"\nload complete ({len(errors)} errors)\n")
            else:
                d.candidate = node
                con.write("load complete\n")
        elif low.startswith(("set ", "delete ")):
            con.write(self.edit(line))
        else:
            con.write(self.invalid(line))

    async def commit(self, low):
        d, con = self.dev, self.con
        bad = self.semantic(d.candidate)
        if bad or d.fault == "commit_fail":
            con.write((bad or "error: could not write to database\n") + "error: commit failed: (statements constraint check failed)\n")
            return
        changed = render(d.candidate) != render(d.config.root)
        m = re.search(r"confirmed(?: (\d+))?", low)
        if m:
            minutes = int(m[1] or 10)
            d.arm_revert(minutes)
            con.write(f"commit confirmed will be automatically rolled back in {minutes} minutes unless confirmed\n")
        else:
            d.confirm()
        d.config.root = d.candidate.copy()
        if changed:
            d.changed_by = self.user
            d.on_config_change()
        d.save()
        con.write("commit complete\n")
        if m:
            con.write(f"\n# commit confirmed will be rolled back in {m[1] or 10} minutes\n")

    def semantic(self, node: Node) -> str:
        defined = {k.text.split()[1] for p, kids in self._walk(node) if p.startswith(" firewall") for k in kids
                   if k.text.startswith("filter ")}  # fmt: skip
        for path, kids in self._walk(node):
            for k in kids:
                m = re.match(r"(?:input|output) (\S+);", k.text)
                if m and " filter" in path and path.startswith(" interfaces") and m[1] not in defined:
                    return f"[edit{path}]\n  'filter'\n    Referenced filter '{m[1]}' is not defined\n"
        if not any(k.text == "system" for k in node.kids):
            return "[edit]\n  'system'\n    Missing mandatory statement: 'root-authentication'\n"
        return ""

    def _walk(self, node: Node, path: str = ""):
        yield path, node.kids
        for k in node.kids:
            if not k.text.endswith(";"):
                yield from self._walk(k, f"{path} {k.text}")

    def edit(self, line: str) -> str:
        words = re.findall(r'"[^"]*"|\S+', line)
        verb, words = words[0].lower(), words[1:]
        if not words or words[0] not in TOP or "bogus" in line:
            return " " * 10 + "^\nsyntax error.\n"
        m = re.search(r"address (\d+\.\d+\.\d+\.\d+)", line)
        if m and any(int(o) > 255 for o in m[1].split(".")):
            return f"error: invalid ip address or hostname: {m[1]} at '{m[1]}'\n"
        node = self.dev.candidate
        i = 0
        while i < len(words):
            for size in (2, 1):
                name = " ".join(words[i : i + size])
                kid = next((k for k in node.kids if k.text == name), None)
                if kid and len(words) >= i + size:
                    break
            if not kid:
                break
            if verb == "delete" and i + size == len(words):
                node.kids.remove(kid)
                return ""
            node, i = kid, i + size
        rest = words[i:]
        if verb == "delete":
            text = " ".join(rest)
            hit = next((k for k in node.kids if k.text == text + ";" or k.text.startswith(text + " ")), None)
            if not hit:
                return "warning: statement not found\n"
            node.kids.remove(hit)
            return ""
        if not rest:
            return ""
        while len(rest) > 2 or (len(rest) == 2 and rest[0] in TWO and i < 2):
            if rest[0] in SINGLE and len(rest) == 2:
                break
            size = 2 if rest[0] in TWO and len(rest) > 2 and rest[1] not in ("input", "output") else 1
            if size == 1 and rest[0] in SINGLE:
                break
            kid = Node(" ".join(rest[:size]))
            node.kids.append(kid)
            node, rest = kid, rest[size:]
            if not rest:
                return ""
        text = " ".join(rest) + ";"
        if rest[0] in SINGLE:
            same = next((k for k in node.kids if k.text.split()[0].rstrip(";") == rest[0]), None)
            if same:
                node.kids[node.kids.index(same)] = Node(text)
                return ""
        if not any(k.text == text for k in node.kids):
            node.kids.append(Node(text))
        return ""

    def leave(self):
        self.in_config = False
