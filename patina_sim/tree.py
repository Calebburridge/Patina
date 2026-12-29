"""Config storage for indentation-style platforms."""

from __future__ import annotations

import re


class Node:
    __slots__ = ("kids", "text")

    def __init__(self, text: str, kids: list[Node] | None = None):
        self.text = text
        self.kids: list[Node] = kids or []

    def copy(self) -> Node:
        return Node(self.text, [k.copy() for k in self.kids])

    def find(self, text: str) -> Node | None:
        return next((k for k in self.kids if k.text == text), None)


def _words(text: str, n: int) -> str:
    return " ".join(text.split()[:n])


def parse(text: str) -> Node:
    root = Node("")
    stack = [(-1, root)]
    lines = text.strip("\n").split("\n")
    i = 0
    while i < len(lines):
        raw = lines[i].rstrip()
        i += 1
        if not raw.strip():
            continue
        depth = len(raw) - len(raw.lstrip())
        body = raw.strip()
        m = re.match(r"(?:banner|header) \S+ (\^C|\S)", body)
        cert = re.match(r"certificate \S+", body)
        if m and m[1] not in body[m.end():]:
            while i < len(lines):
                body += "\n" + lines[i]
                i += 1
                if m[1] in lines[i - 1]:
                    break
        elif cert:
            while i < len(lines):
                body += "\n" + lines[i]
                i += 1
                if lines[i - 1].strip() == "quit":
                    break
        while stack[-1][0] >= depth:
            stack.pop()
        node = Node(body)
        stack[-1][1].kids.append(node)
        stack.append((depth, node))
    return root


class Config:
    def __init__(self, text: str):
        self.root = parse(text)
        self.ranks: dict[str, int] = {}
        for i, k in enumerate(self.root.kids):
            self.ranks.setdefault(_words(k.text, 2), i)
            self.ranks[_words(k.text, 1)] = i

    def snapshot(self) -> Node:
        return self.root.copy()

    def insert(self, parent: Node, node: Node) -> None:
        """Real devices print config in a fixed order, whatever order it was typed in."""
        if parent is not self.root:
            parent.kids.append(node)
            return
        rank = self._rank(node.text)
        pos = len(parent.kids)
        while pos > 0 and self._rank(parent.kids[pos - 1].text) > rank:
            pos -= 1
        parent.kids.insert(pos, node)

    def _rank(self, text: str) -> float:
        return self.ranks.get(_words(text, 2), self.ranks.get(_words(text, 1), len(self.ranks)))
