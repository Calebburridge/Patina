"""Line and word diffs that stay fast on large configs full of repeated lines."""

from __future__ import annotations

import difflib
import re
from collections import Counter

_WORD = re.compile(r"\s+|[A-Za-z0-9_.:\-/]+|.")


def opcodes(a: list[str], b: list[str]) -> list[tuple[str, int, int, int, int]]:
    """Like SequenceMatcher.get_opcodes(), anchored on lines that are unique in both texts."""
    pairs = _match(a, 0, len(a), b, 0, len(b))
    out: list[tuple[str, int, int, int, int]] = []
    ai = bi = 0
    for i, j, n in [*pairs, (len(a), len(b), 0)]:
        if ai < i or bi < j:
            tag = "replace" if ai < i and bi < j else "delete" if ai < i else "insert"
            out.append((tag, ai, i, bi, j))
        if n:
            if out and out[-1][0] == "equal" and out[-1][2] == i:
                out[-1] = ("equal", out[-1][1], i + n, out[-1][3], j + n)
            else:
                out.append(("equal", i, i + n, j, j + n))
        ai, bi = i + n, j + n
    return out


def _match(a, alo, ahi, b, blo, bhi) -> list[tuple[int, int, int]]:
    out, stack = [], [(alo, ahi, blo, bhi)]
    while stack:
        alo, ahi, blo, bhi = stack.pop()
        n = 0
        while alo + n < ahi and blo + n < bhi and a[alo + n] == b[blo + n]:
            n += 1
        if n:
            out.append((alo, blo, n))
            alo, blo = alo + n, blo + n
        n = 0
        while ahi - n > alo and bhi - n > blo and a[ahi - n - 1] == b[bhi - n - 1]:
            n += 1
        if n:
            out.append((ahi - n, bhi - n, n))
            ahi, bhi = ahi - n, bhi - n
        if alo >= ahi or blo >= bhi:
            continue
        ca, cb = Counter(a[alo:ahi]), Counter(b[blo:bhi])
        where = {b[j]: j for j in range(blo, bhi) if cb[b[j]] == 1}
        anchors = [(i, where[a[i]]) for i in range(alo, ahi) if ca[a[i]] == 1 and a[i] in where]
        anchors = _increasing(anchors)
        if anchors:
            pa, pb = alo, blo
            for i, j in anchors:
                stack.append((pa, i, pb, j))
                pa, pb = i, j
            # The first element of each later range is an anchor, so progress is guaranteed.
            stack.append((pa, ahi, pb, bhi))
        elif (ahi - alo) * (bhi - blo) <= 4_000_000:
            sm = difflib.SequenceMatcher(None, a[alo:ahi], b[blo:bhi], autojunk=False)
            out += [(alo + m.a, blo + m.b, m.size) for m in sm.get_matching_blocks() if m.size]
    return sorted(out)


def _increasing(pairs: list[tuple[int, int]]) -> list[tuple[int, int]]:
    """Longest run of anchors that keeps the same order in both texts (patience sorting)."""
    import bisect

    tops: list[int] = []
    piles: list[int] = []
    back: list[int] = []
    for idx, (_, j) in enumerate(pairs):
        k = bisect.bisect_left(tops, j)
        back.append(piles[k - 1] if k else -1)
        if k == len(tops):
            tops.append(j)
            piles.append(idx)
        else:
            tops[k], piles[k] = j, idx
    out, k = [], piles[-1] if piles else -1
    while k >= 0:
        out.append(pairs[k])
        k = back[k]
    return out[::-1]


def _words(x: str, y: str) -> tuple[list[list[int]], list[list[int]]]:
    wa, wb = _WORD.findall(x), _WORD.findall(y)
    sm = difflib.SequenceMatcher(None, wa, wb, autojunk=False)
    if sm.ratio() < 0.3:
        return [], []
    pa, pb = [0], [0]
    for w in wa:
        pa.append(pa[-1] + len(w))
    for w in wb:
        pb.append(pb[-1] + len(w))
    ls, rs = [], []
    for tag, i1, i2, j1, j2 in sm.get_opcodes():
        if tag != "equal":
            if i2 > i1:
                ls.append([pa[i1], pa[i2]])
            if j2 > j1:
                rs.append([pb[j1], pb[j2]])
    return ls, rs


def rows(left: str, right: str) -> dict:
    """Rows for the diff view. Each is [type, left no, left text, right no, right text, left spans, right spans]."""
    a, b = left.rstrip("\n").split("\n"), right.rstrip("\n").split("\n")
    out: list[list] = []
    added = removed = changes = 0
    for tag, i1, i2, j1, j2 in opcodes(a, b):
        if tag == "equal":
            out += [["eq", i1 + k + 1, a[i1 + k], j1 + k + 1] for k in range(i2 - i1)]
            continue
        changes += 1
        removed += i2 - i1
        added += j2 - j1
        for k in range(max(i2 - i1, j2 - j1)):
            i, j = i1 + k, j1 + k
            if i < i2 and j < j2:
                ls, rs = _words(a[i], b[j])
                out.append(["chg", i + 1, a[i], j + 1, b[j], ls, rs])
            elif i < i2:
                out.append(["del", i + 1, a[i], None, None])
            else:
                out.append(["add", None, None, j + 1, b[j]])
    return {"rows": out, "added": added, "removed": removed, "changes": changes}


def counts(left: str, right: str) -> tuple[int, int]:
    a, b = left.split("\n"), right.split("\n")
    added = removed = 0
    for tag, i1, i2, j1, j2 in opcodes(a, b):
        if tag != "equal":
            removed += i2 - i1
            added += j2 - j1
    return added, removed


def unified(left: str, right: str, limit: int = 60, context: int = 2) -> str:
    """Short text diff for alerts."""
    a, b = left.rstrip("\n").split("\n"), right.rstrip("\n").split("\n")
    out: list[str] = []
    for tag, i1, i2, j1, j2 in opcodes(a, b):
        if tag == "equal":
            continue
        out.append(f"@@ line {i1 + 1} @@")
        out += [f"  {x}" for x in a[max(0, i1 - context) : i1]]
        out += [f"- {x}" for x in a[i1:i2]]
        out += [f"+ {x}" for x in b[j1:j2]]
        if len(out) > limit:
            return "\n".join([*out[:limit], "... (more in Patina)"])
    return "\n".join(out)
