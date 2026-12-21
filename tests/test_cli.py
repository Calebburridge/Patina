"""The patina command: config checks, migrations, localhost-only serving, worker."""

from __future__ import annotations

import sqlite3
import threading
from collections.abc import Callable
from contextlib import closing
from pathlib import Path
from typing import Any

import pytest

from app import cli
from app.settings import AppConfig
from worker.main import run as run_worker

Env = Callable[..., dict[str, str]]


@pytest.fixture
def env(make_env: Env, monkeypatch: pytest.MonkeyPatch) -> dict[str, str]:
    values = make_env()
    for key, value in values.items():
        monkeypatch.setenv(key, value)
    monkeypatch.delenv("PUSH_ENABLED", raising=False)
    return values


def test_check_config_ok(env: dict[str, str], capsys: pytest.CaptureFixture[str]) -> None:
    assert cli.main(["check-config"]) == 0
    out = capsys.readouterr().out
    assert "config OK" in out
    assert "push_enabled=false" in out


def test_refuses_to_start_on_bad_config(
    env: dict[str, str], capsys: pytest.CaptureFixture[str]
) -> None:
    (Path(env["PATINA_CONFIG_DIR"]) / "settings.yaml").write_text("syslog: {}", encoding="utf-8")
    for command in (["check-config"], ["migrate"], ["serve"], ["worker"]):
        with pytest.raises(SystemExit) as info:
            cli.main(command)
        assert info.value.code == 2
    assert "refusing to start" in capsys.readouterr().err


def test_migrate_creates_audit_table(env: dict[str, str]) -> None:
    assert cli.main(["migrate"]) == 0
    with closing(sqlite3.connect(env["PATINA_DB_PATH"])) as conn:
        names = {r[0] for r in conn.execute("SELECT name FROM sqlite_master")}
    assert {"audit_event", "audit_event_no_update", "audit_event_no_delete"} <= names


def test_serve_binds_localhost_only(env: dict[str, str], monkeypatch: pytest.MonkeyPatch) -> None:
    # Safety requirement 14: the app listens only on localhost.
    calls: list[dict[str, Any]] = []
    import uvicorn

    monkeypatch.setattr(uvicorn, "run", lambda app, **kw: calls.append(kw))
    assert cli.main(["serve", "--port", "8123"]) == 0
    assert calls[0]["host"] == "127.0.0.1"
    assert calls[0]["port"] == 8123
    assert "--host" not in cli.build_parser().format_help()


def test_worker_stops_on_event(app_config: AppConfig) -> None:
    stop = threading.Event()
    stop.set()
    assert run_worker(app_config, stop) == 0


def test_worker_command(env: dict[str, str], monkeypatch: pytest.MonkeyPatch) -> None:
    import worker.main

    seen: list[AppConfig] = []
    monkeypatch.setattr(worker.main, "run", lambda cfg: seen.append(cfg) or 0)
    assert cli.main(["worker"]) == 0
    assert seen and seen[0].push_enabled is False
