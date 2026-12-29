"""Five-field cron expressions, in local time."""

from __future__ import annotations

import datetime as dt

_NAMES = {n: i for i, n in enumerate(["sun", "mon", "tue", "wed", "thu", "fri", "sat"])}
_FIELDS = [("minute", 0, 59), ("hour", 0, 23), ("day of month", 1, 31), ("month", 1, 12), ("day of week", 0, 7)]


def _field(text: str, name: str, lo: int, hi: int) -> set[int]:
    out: set[int] = set()
    for part in text.lower().split(","):
        body, _, step = part.partition("/")
        if step and (not step.isdigit() or int(step) < 1):
            raise ValueError(f"Bad step in {name}: {part!r}")
        if name == "day of week":
            for n, i in _NAMES.items():
                body = body.replace(n, str(i))
        if body == "*":
            a, b = lo, hi
        else:
            first, dash, last = body.partition("-")
            if not first.isdigit() or (dash and not last.isdigit()):
                raise ValueError(f"Bad {name}: {part!r}")
            a = int(first)
            b = int(last) if dash else (hi if step else a)
        if not (lo <= a <= hi and lo <= b <= hi and a <= b):
            raise ValueError(f"The {name} must be from {lo} to {hi}: {part!r}")
        out.update(range(a, b + 1, int(step or 1)))
    return out


def parse(expr: str) -> list[set[int]]:
    parts = expr.split()
    if len(parts) != 5:
        raise ValueError("A cron schedule has 5 fields: minute, hour, day of month, month, day of week")
    out = [_field(p, *f) for p, f in zip(parts, _FIELDS, strict=True)]
    if 7 in out[4]:
        out[4].add(0)
    return out


def next_run(expr: str, after: float) -> float:
    """The first matching minute after a time. Works on wall-clock time, so a daily job stays daily across DST."""
    minute, hour, dom, month, dow = parse(expr)
    any_dom, any_dow = expr.split()[2] == "*", expr.split()[4] == "*"
    t = dt.datetime.fromtimestamp(after).replace(second=0, microsecond=0) + dt.timedelta(minutes=1)
    end = t + dt.timedelta(days=366 * 5)
    while t < end:
        if t.month not in month:
            t = (t.replace(day=1, hour=0, minute=0) + dt.timedelta(days=32)).replace(day=1)
            continue
        wd = (t.weekday() + 1) % 7
        in_dom, in_dow = t.day in dom, wd in dow
        # Standard cron: when both day fields are set, either may match.
        day_ok = (in_dom and in_dow) if any_dom or any_dow else (in_dom or in_dow)
        if not day_ok:
            t = t.replace(hour=0, minute=0) + dt.timedelta(days=1)
            continue
        if t.hour not in hour:
            t = t.replace(minute=0) + dt.timedelta(hours=1)
            continue
        if t.minute not in minute:
            t += dt.timedelta(minutes=1)
            continue
        stamp = t.timestamp()
        if stamp > after:
            return stamp
        t += dt.timedelta(minutes=1)
    raise ValueError("This schedule never runs")
