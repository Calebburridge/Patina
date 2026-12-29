"""Platform drivers. A driver is a YAML file, so adding a platform needs no Python."""

from __future__ import annotations

import copy
from dataclasses import dataclass, field
from functools import cached_property
from pathlib import Path
from typing import Any

import regex
import yaml

BUILTIN_DIR = Path(__file__).parent / "drivers"
# Upper bound for one regex on one text. Driver files can come from users.
RE_TIMEOUT = 5.0

LIST_KEYS = {
    "errors", "warnings", "capture_errors", "strip", "noise", "secrets", "detect", "confirmations",
    "dangerous", "multiline", "startup_ignore_sections",
}  # fmt: skip


class DriverError(ValueError):
    pass


def compile_re(pattern: str, flags: int = 0) -> regex.Pattern:
    try:
        return regex.compile(pattern, flags | regex.VERSION0)
    except regex.error as exc:
        raise DriverError(f"Invalid regular expression {pattern!r}: {exc}") from None


def _merge(base: dict, child: dict) -> dict:
    out = copy.deepcopy(base)
    for key, value in child.items():
        if key.endswith("+"):
            out[key[:-1]] = list(out.get(key[:-1]) or []) + list(value or [])
        elif isinstance(value, dict) and isinstance(out.get(key), dict) and key not in ("safety", "restore", "save"):
            out[key] = _merge(out[key], value)
        else:
            out[key] = copy.deepcopy(value)
    return out


@dataclass
class Driver:
    data: dict[str, Any]
    source: str = "built-in"
    path: str = field(default="", repr=False)

    def __getattr__(self, item: str) -> Any:
        try:
            return self.__dict__["data"][item]
        except KeyError:
            raise AttributeError(item) from None

    @cached_property
    def noise_re(self) -> list[regex.Pattern]:
        return [compile_re(p) for p in self.data["noise"]]

    @cached_property
    def strip_re(self) -> list[regex.Pattern]:
        return [compile_re(p) for p in self.data["strip"]]

    @cached_property
    def secret_re(self) -> list[regex.Pattern]:
        return [compile_re(p) for p in self.data["secrets"]]

    @cached_property
    def error_re(self) -> list[regex.Pattern]:
        return [compile_re(p) for p in self.data["errors"]]

    @cached_property
    def warning_re(self) -> list[regex.Pattern]:
        return [compile_re(p) for p in self.data["warnings"]]

    @cached_property
    def capture_error_re(self) -> list[regex.Pattern]:
        return [compile_re(p) for p in self.data["capture_errors"]]

    @cached_property
    def dangerous_re(self) -> list[regex.Pattern]:
        return [compile_re(p) for p in self.data["dangerous"]]

    @cached_property
    def comment_re(self) -> regex.Pattern:
        return compile_re(self.data["comment"])

    @cached_property
    def multiline_re(self) -> list[tuple[regex.Pattern, str]]:
        return [(compile_re(m["start"]), m["end"]) for m in self.data["multiline"]]

    def prompt(self, which: str, host: str | None = None) -> str:
        """Prompt regex source for one mode. Uses the learned hostname when there is one."""
        if host is None:
            name = self.data["host_pattern"]
        elif which == "config" and len(host) > 16:
            # Several platforms shorten long hostnames in config-mode prompts.
            name = regex.escape(host[:16]) + r"[\w.\-/:@]*"
        else:
            name = regex.escape(host)
        return self.data["prompts"][which].replace("{host}", name)

    @property
    def has_enable(self) -> bool:
        return bool(self.data.get("enable"))

    def public(self) -> dict[str, Any]:
        d = self.data
        return {
            "name": d["name"], "label": d["label"], "vendor": d["vendor"], "source": self.source,
            "safety": {k: d["safety"].get(k) for k in ("kind", "label", "detail", "staged")},
            "has_startup": bool(d["commands"].get("startup")), "has_save": bool(d.get("save")),
            "has_enable": self.has_enable,
            "restore": (d.get("restore") or {}).get("method"), "noise": d["noise"],
            "complete": d["complete"]["method"], "notes": d.get("notes", ""),
            "syslog": bool(d.get("syslog_change")),
            "running_command": d["commands"]["running"], "startup_command": d["commands"].get("startup", []),
        }  # fmt: skip


def _validate(data: dict, where: str) -> None:
    for key in ("name", "label", "prompts", "commands", "complete"):
        if not data.get(key):
            raise DriverError(f"{where}: missing required key '{key}'")
    if not regex.fullmatch(r"[a-z0-9_]+", data["name"]):
        raise DriverError(f"{where}: 'name' may contain only a-z, 0-9 and _")
    for key in LIST_KEYS:
        if not isinstance(data.get(key), list):
            raise DriverError(f"{where}: '{key}' must be a list")
    if data["complete"].get("method") not in ("end_marker", "balanced_braces", "double_read"):
        raise DriverError(f"{where}: complete.method must be end_marker, balanced_braces or double_read")
    if data["complete"]["method"] == "end_marker" and not data["complete"].get("end"):
        raise DriverError(f"{where}: complete.end is required with the end_marker method")
    if not data["commands"].get("running"):
        raise DriverError(f"{where}: commands.running is required")
    for pattern in data["secrets"]:
        if "(?P<secret>" not in pattern:
            raise DriverError(f"{where}: secret pattern needs a (?P<secret>...) group: {pattern}")
    if (data.get("restore") or {}).get("method") not in (None, "delta", "load_override"):
        raise DriverError(f"{where}: restore.method must be delta or load_override")


class Registry:
    """Loads built-in drivers, then the user's. A user driver may replace a built-in one."""

    def __init__(self, user_dir: Path | None = None):
        self.user_dir = user_dir
        self.drivers: dict[str, Driver] = {}
        self.problems: list[str] = []
        self.reload()

    def reload(self) -> None:
        raw: dict[str, tuple[dict, str, str]] = {}
        problems: list[str] = []
        sources = [(BUILTIN_DIR, "built-in")]
        if self.user_dir and self.user_dir.is_dir():
            sources.append((self.user_dir, "user"))
        for folder, source in sources:
            for path in sorted(folder.glob("*.y*ml")):
                try:
                    data = yaml.safe_load(path.read_text(encoding="utf-8"))
                    if not isinstance(data, dict) or not data.get("name"):
                        raise DriverError("not a driver file (no 'name')")
                    raw[data["name"]] = (data, source, str(path))
                except (yaml.YAMLError, DriverError, OSError, UnicodeDecodeError) as exc:
                    problems.append(f"{path.name}: {exc}")

        def resolve(name: str, seen: tuple[str, ...] = ()) -> dict:
            if name in seen:
                raise DriverError(f"circular 'extends': {' -> '.join((*seen, name))}")
            if name not in raw:
                raise DriverError(f"extends unknown driver '{name}'")
            data = raw[name][0]
            parent = data.get("extends") or (None if name == "_base" else "_base")
            if not parent:
                return copy.deepcopy(data)
            merged = _merge(resolve(parent, (*seen, name)), data)
            merged["abstract"] = bool(data.get("abstract"))
            return merged

        drivers: dict[str, Driver] = {}
        for name, (_, source, path) in raw.items():
            try:
                data = resolve(name)
                if data.get("abstract"):
                    continue
                _validate(data, Path(path).name)
                drv = Driver(data, source, path)
                for attr in ("noise_re", "strip_re", "secret_re", "error_re", "warning_re", "capture_error_re",
                             "dangerous_re", "comment_re", "multiline_re"):  # fmt: skip
                    getattr(drv, attr)
                for which in ("user", "privileged", "config"):
                    compile_re(drv.prompt(which))
                drivers[name] = drv
            except (DriverError, KeyError, TypeError, AttributeError) as exc:
                problems.append(f"{Path(path).name}: {exc}")
        self.drivers, self.problems = drivers, problems

    def get(self, name: str) -> Driver:
        try:
            return self.drivers[name]
        except KeyError:
            raise DriverError(f"Unknown platform '{name}'. Known: {', '.join(sorted(self.drivers))}") from None

    def detect(self, text: str) -> str | None:
        """Identify a platform from version output. Derived drivers are tried before their parents."""
        order = sorted(self.drivers.values(), key=lambda d: (d.source != "user", -self._depth(d)))
        for drv in order:
            if any(compile_re(p).search(text, timeout=RE_TIMEOUT) for p in drv.data["detect"]):
                return drv.data["name"]
        return None

    def _depth(self, drv: Driver) -> int:
        depth, cur = 0, drv.data.get("extends")
        while cur and cur in self.drivers:
            depth, cur = depth + 1, self.drivers[cur].data.get("extends")
        return depth
