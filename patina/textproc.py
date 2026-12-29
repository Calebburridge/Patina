"""Turning what a device printed into a config that can be trusted, compared and shown."""

from __future__ import annotations

import hashlib
import hmac
import re
from collections.abc import Iterable

import regex

from .driver import RE_TIMEOUT, Driver
from .errors import CaptureError

_ANSI = re.compile(
    r"\x1b\[(?P<args>[0-9;?]*)(?P<cmd>[A-Za-z@])|\x1b[()][A-Z0-9]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b[=>78DEHMNOcZ]"
)
_CONTROL = re.compile(r"[\x00\x07\x0b\x0c\x0e-\x1a\x1c-\x1f\x7f]")
_PAGER_LEFTOVER = re.compile(r"(?i)(?:-{2,} ?\(?more\b|<--- more --->|---\(more)")


def _render_line(line: str) -> str:
    """Replay backspaces, carriage returns and erase codes the way a terminal would."""
    cells: list[str] = []
    col = 0
    i = 0
    while i < len(line):
        ch = line[i]
        if ch == "\r":
            col = 0
        elif ch == "\b":
            col = max(0, col - 1)
        elif ch == "\x1b":
            m = _ANSI.match(line, i)
            if not m:
                i += 1
                continue
            if m["cmd"] == "K":
                arg = m["args"] or "0"
                if arg == "0":
                    del cells[col:]
                elif arg == "2":
                    cells = []
                    col = 0
            elif m["cmd"] == "D":
                col = max(0, col - int(m["args"] or 1))
            elif m["cmd"] == "G":
                col = max(0, int(m["args"] or 1) - 1)
            i = m.end()
            continue
        else:
            while len(cells) < col:
                cells.append(" ")
            if col < len(cells):
                cells[col] = ch
            else:
                cells.append(ch)
            col += 1
        i += 1
    return "".join(cells).rstrip()


def clean(text: str) -> str:
    """Terminal output to plain text. Lines without control codes keep their exact content."""
    out = []
    for line in text.replace("\r\r\n", "\n").replace("\r\n", "\n").split("\n"):
        if "\r" in line or "\b" in line or "\x1b" in line:
            line = _render_line(line)
        out.append(_CONTROL.sub("", line))
    return "\n".join(out)


def _match_any(patterns: Iterable[regex.Pattern], line: str) -> bool:
    return any(p.search(line, timeout=RE_TIMEOUT) for p in patterns)


def tidy_capture(driver: Driver, text: str) -> str:
    """Remove command chatter such as 'Building configuration...', and outer blank lines."""
    lines = [ln for ln in text.split("\n") if not _match_any(driver.strip_re, ln)]
    while lines and not lines[0].strip():
        lines.pop(0)
    while lines and not lines[-1].strip():
        lines.pop()
    return "\n".join(lines) + "\n" if lines else ""


def check_complete(driver: Driver, text: str, command: str, kind: str = "running") -> None:
    """Raise CaptureError unless the text is a whole config. This is what keeps bad backups out."""
    lines = text.split("\n")
    body = [ln for ln in lines if ln.strip()]
    where = f'output of "{command}"'
    if not body:
        raise CaptureError(f"The {where} was empty.", "Check that this account may view the full config.")
    for ln in body[:15] + body[-5:]:
        if _match_any(driver.capture_error_re, ln):
            raise CaptureError(f'The device refused "{command}": {ln.strip()[:200]}',
                               "Check the account's privilege level and the platform setting.")  # fmt: skip
    for number, ln in enumerate(lines, 1):
        if _PAGER_LEFTOVER.search(ln):
            raise CaptureError(f"The {where} contains a pager prompt at line {number}.",
                               "Paging could not be turned off cleanly, so the capture was discarded.")  # fmt: skip
    rule = driver.complete
    if len(body) < rule.get("min_lines", 0):
        raise CaptureError(f"The {where} has only {len(body)} lines, so it is not a full config: {body[0][:120]}")
    for pattern in rule.get("must_contain", []):
        if not regex.search(pattern, text, timeout=RE_TIMEOUT):
            raise CaptureError(f"The {where} is missing a line every {driver.label} config has ({pattern}).",
                               "It was discarded as incomplete.")  # fmt: skip
    if rule["method"] == "end_marker":
        tail = body[-4:]
        if not any(regex.search(rule["end"], ln, timeout=RE_TIMEOUT) for ln in tail):
            raise CaptureError(f'The {where} stops at line {len(lines) - 1} ("{body[-1].strip()[:80]}") without its '
                               "end marker.", "The capture was cut short and was discarded.")  # fmt: skip
    elif rule["method"] == "balanced_braces":
        opened = sum(1 for ln in body if regex.search(r"\{\s*(?:##.*|/\*.*\*/\s*)?$", ln))
        closed = sum(1 for ln in body if regex.match(r"\s*\}\s*(?:##.*)?$", ln))
        if opened != closed or opened == 0:
            raise CaptureError(f"The {where} has {opened} opening and {closed} closing braces.",
                               "The capture was cut short and was discarded.")  # fmt: skip


def normalize(driver: Driver, text: str, extra: Iterable[regex.Pattern] = (), startup_compare: bool = False) -> str:
    """The text used for comparing: noise lines and trailing spaces removed."""
    patterns = [*driver.noise_re, *extra]
    out: list[str] = []
    skip_indent: int | None = None
    ignore = [regex.compile(p) for p in driver.startup_ignore_sections] if startup_compare else []
    for ln in text.split("\n"):
        ln = ln.rstrip()
        if skip_indent is not None:
            if not ln or len(ln) - len(ln.lstrip()) > skip_indent or ln.strip() == "quit":
                continue
            skip_indent = None
        if ignore and any(p.search(ln) for p in ignore):
            skip_indent = len(ln) - len(ln.lstrip())
            continue
        if _match_any(patterns, ln):
            continue
        if startup_compare and not ln.strip():
            continue
        out.append(ln)
    return "\n".join(out).strip("\n") + "\n"


def digest(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


class Masker:
    """Replaces secrets with a short keyed tag, so a masked diff still shows that one changed."""

    def __init__(self, key: bytes):
        self.key = key

    def tag(self, secret: str) -> str:
        return "<secret:" + hmac.new(self.key, secret.encode(), hashlib.sha256).hexdigest()[:6] + ">"

    def mask_line(self, driver: Driver, line: str) -> str:
        spans = []
        for pattern in driver.secret_re:
            for m in pattern.finditer(line, timeout=RE_TIMEOUT):
                if m["secret"] is not None:
                    spans.append(m.span("secret"))
        if not spans:
            return line
        spans.sort()
        out, pos = [], 0
        for start, end in spans:
            if start < pos:
                continue
            out += [line[pos:start], self.tag(line[start:end])]
            pos = end
        return "".join(out) + line[pos:]

    def mask(self, driver: Driver, text: str) -> str:
        return "\n".join(self.mask_line(driver, ln) for ln in text.split("\n"))

    def scrub(self, driver: Driver, text: str, units: list[str]) -> str:
        """Mask a message that may quote part of what was sent, such as a rejected line. The quote can sit anywhere
        in the message and can be cut short, so the secrets are looked up in the sent lines, not in the message."""
        for line in {ln.strip() for u in units for ln in u.split("\n")}:
            masked = self.mask_line(driver, line)
            if masked == line:
                continue
            for size in (len(line), 160, 120, 80, 60):
                text = text.replace(line[:size], masked if size >= len(line) else masked[:size])
            for pattern in driver.secret_re:
                for m in pattern.finditer(line, timeout=RE_TIMEOUT):
                    if m["secret"] and len(m["secret"]) > 3:
                        text = text.replace(m["secret"], self.tag(m["secret"]))
        return self.mask(driver, text)


def find_cli_problems(driver: Driver, output: str) -> tuple[list[str], list[str]]:
    """Split a command's output into error lines and warning lines."""
    errors, warnings = [], []
    for ln in output.split("\n"):
        if not ln.strip():
            continue
        if _match_any(driver.error_re, ln):
            errors.append(ln.strip()[:300])
        elif _match_any(driver.warning_re, ln):
            warnings.append(ln.strip()[:300])
    return errors, warnings


def split_units(driver: Driver, text: str) -> list[str]:
    """Break a payload into units sent one at a time. A banner or certificate stays in one piece."""
    lines = text.replace("\r\n", "\n").split("\n")
    units: list[str] = []
    i = 0
    while i < len(lines):
        line = lines[i].rstrip()
        i += 1
        if not line.strip():
            continue
        for start, end in driver.multiline_re:
            m = start.search(line, timeout=RE_TIMEOUT)
            if not m:
                continue
            block = [line]
            if end == "delim":
                delim = m["delim"]
                closed = delim in line[m.end("delim"):]
                while not closed and i < len(lines):
                    block.append(lines[i].rstrip())
                    closed = delim in lines[i]
                    i += 1
            else:
                closed = False
                while not closed and i < len(lines):
                    block.append(lines[i].rstrip())
                    closed = bool(regex.search(end, lines[i], timeout=RE_TIMEOUT))
                    i += 1
            if not closed:
                raise CaptureError(f'The block starting with "{line.strip()[:60]}" has no closing delimiter.')
            units.append("\n".join(block))
            break
        else:
            if not driver.comment_re.search(line, timeout=RE_TIMEOUT):
                units.append(line)
    return units
