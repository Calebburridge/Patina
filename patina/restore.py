"""Work out the commands that turn one config into another, for platforms without a native replace.

The result is shown to the user before anything is sent. After the restore, Patina backs the device up
again and runs this comparison once more. An empty plan is the proof that the restore worked.
"""

from __future__ import annotations

import difflib
from dataclasses import dataclass, field

import regex

from .driver import RE_TIMEOUT, Driver


@dataclass
class Node:
    text: str
    children: list[Node] = field(default_factory=list)


@dataclass
class Plan:
    lines: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)


def _hit(patterns: list[str], line: str) -> regex.Match | None:
    for p in patterns or []:
        m = regex.search(p, line, timeout=RE_TIMEOUT)
        if m:
            return m
    return None


def parse(driver: Driver, text: str) -> list[Node]:
    """Indentation-based config to a tree. Banners and certificates become one node each."""
    rules = driver.restore or {}
    lines = text.replace("\r\n", "\n").split("\n")
    if rules.get("strip_indent_top"):
        lines = _dedent_groups(lines)
    root = Node("")
    stack: list[tuple[int, Node]] = [(-1, root)]
    i = 0
    while i < len(lines):
        raw = lines[i].rstrip()
        i += 1
        if not raw.strip() or _hit(rules.get("skip", []), raw):
            continue
        indent = len(raw) - len(raw.lstrip())
        body = raw.strip()
        for start, end in driver.multiline_re:
            m = start.search(raw, timeout=RE_TIMEOUT)
            if not m:
                continue
            block = [body]
            if end == "delim":
                if m["delim"] not in raw[m.end("delim"):]:
                    while i < len(lines):
                        block.append(lines[i].rstrip())
                        i += 1
                        if m["delim"] in block[-1]:
                            break
            else:
                while i < len(lines):
                    block.append(lines[i].rstrip())
                    i += 1
                    if regex.search(end, block[-1], timeout=RE_TIMEOUT):
                        break
            body = "\n".join(block)
            break
        while stack[-1][0] >= indent:
            stack.pop()
        node = Node(body)
        stack[-1][1].children.append(node)
        if "\n" not in body:
            stack.append((indent, node))
    return root.children


def _dedent_groups(lines: list[str]) -> list[str]:
    """Comware separates blocks with '#' and indents global commands by one space."""
    out: list[str] = []
    base: int | None = None
    for ln in lines:
        if ln.strip().startswith("#") or not ln.strip():
            base = None
            out.append(ln)
            continue
        indent = len(ln) - len(ln.lstrip())
        if base is None:
            base = indent
        out.append(ln[min(base, indent):])
    return out


class _Differ:
    def __init__(self, driver: Driver):
        self.r = driver.restore
        self.neg = self.r["negate"]
        self.exit = self.r["section_exit"]
        self.notes: list[str] = []

    def negate(self, line: str) -> str:
        first = line.split("\n")[0]
        if first.startswith(self.neg):
            return first[len(self.neg):]
        m = regex.match(r"(\d+) (?:permit|deny|remark)\b", first)
        if m:
            return f"{self.neg}{m[1]}"
        m = regex.match(r"(banner \S+)", first)
        if m and "\n" in line:
            return self.neg + m[1]
        return self.neg + first

    def key(self, line: str) -> str | None:
        m = _hit(self.r.get("overwrite", []), line.split("\n")[0])
        return m[1] if m else None

    def level(self, cur: list[Node], tgt: list[Node], depth: int = 0) -> tuple[list[str], list[str], list[str]]:
        """Returns (removals inside sections, removals at this level, additions)."""
        pad = " " * depth
        cur_by, tgt_by = {n.text: n for n in cur}, {n.text: n for n in tgt}
        add_keys = {self.key(n.text) for n in tgt if n.text not in cur_by} - {None}
        inner: list[str] = []
        gone: list[str] = []
        add: list[str] = []
        grouped = self._ordered_groups(cur, tgt, gone, add) if depth == 0 else set()

        for n in reversed(cur):
            if n.text in tgt_by or n.text in grouped:
                continue
            if self.key(n.text) in add_keys and self.key(n.text) is not None:
                continue
            if _hit(self.r.get("no_remove", []), n.text):
                if n.children:
                    sub = self._section(n, Node(n.text), depth)
                    inner += sub[0]
                elif depth == 0:
                    self.notes.append(f'"{n.text[:80]}" is not in the target and cannot be removed by command. '
                                      "It was left in place.")  # fmt: skip
                continue
            gone.append(pad + self.negate(n.text))

        for n in tgt:
            if n.text in grouped:
                continue
            old = cur_by.get(n.text)
            if old is None:
                add += self._emit(n, depth)
            elif old.children or n.children:
                if _hit(self.r.get("ordered", []), n.text) and self._reorder_needed(old, n):
                    gone.append(pad + self.neg + n.text)
                    add += self._emit(n, depth)
                    self.notes.append(f'"{n.text[:80]}" is removed and re-created, because the order of its entries '
                                      "changes. It is briefly absent.")  # fmt: skip
                    continue
                rem, adds = self._section(old, n, depth)
                inner += rem
                add += adds
        return inner, gone, add

    def _section(self, old: Node, new: Node, depth: int) -> tuple[list[str], list[str]]:
        pad = " " * depth
        i, g, a = self.level(old.children, new.children, depth + 1)
        rem = [pad + old.text, *g, *i, pad + " " + self.exit] if (i or g) else []
        adds = [pad + new.text, *a, pad + " " + self.exit] if a else []
        return rem, adds

    def _emit(self, n: Node, depth: int) -> list[str]:
        pad = " " * depth
        first, *rest = n.text.split("\n")
        out = ["\n".join([pad + first, *rest])]
        for c in n.children:
            out += self._emit(c, depth + 1)
        if n.children:
            out.append(pad + " " + self.exit)
        return out

    @staticmethod
    def _reorder_needed(old: Node, new: Node) -> bool:
        a, b = [c.text for c in old.children], [c.text for c in new.children]
        if a == b or all(regex.match(r"\d+ ", t) for t in a + b):
            return False
        return b[: len(a)] != a

    def _ordered_groups(self, cur: list[Node], tgt: list[Node], gone: list[str], add: list[str]) -> set[str]:
        """Flat lists whose order matters (ASA access lists). Uses 'line N' to insert in place."""
        handled: set[str] = set()
        for pattern in self.r.get("ordered_prefix", []):
            groups: dict[str, tuple[list[str], list[str]]] = {}
            for idx, nodes in enumerate((cur, tgt)):
                for n in nodes:
                    m = regex.match(pattern, n.text)
                    if m:
                        groups.setdefault(m[1], ([], []))[idx].append(n.text)
            for prefix, (a, b) in groups.items():
                handled.update(a, b)
                if a == b:
                    continue
                for op, i1, i2, j1, j2 in difflib.SequenceMatcher(None, a, b, autojunk=False).get_opcodes():
                    if op in ("delete", "replace"):
                        gone += [self.neg + t for t in a[i1:i2]]
                    if op in ("insert", "replace"):
                        add += [f"{prefix} line {j + 1}{b[j][len(prefix):]}" for j in range(j1, j2)]
        return handled


def delta(driver: Driver, current: str, target: str) -> Plan:
    """Commands that change `current` into `target`."""
    if (driver.restore or {}).get("method") != "delta":
        raise ValueError(f"{driver.label} has no command-based restore")
    d = _Differ(driver)
    inner, gone, add = d.level(parse(driver, current), parse(driver, target))
    return Plan(inner + gone + add, d.notes)
