"""Shared fixtures. Everything is local: temp dirs, temp SQLite, loopback sockets."""

from __future__ import annotations

import copy
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
import yaml

from app.settings import AppConfig, load_config

# A complete, valid settings document using made-up values only.
VALID_SETTINGS: dict[str, Any] = {
    "oxidized": {"api_url": "http://oxidized:8888", "repo_path": "/data/oxidized/configs.git"},
    "auth": {
        "local": {"enabled": True},
        "oidc": {
            "enabled": False,
            "issuer": "https://login.microsoftonline.com/<tenant-id>/v2.0",
            "client_id": "<app-id>",
            "client_secret_file": "/run/secrets/oidc_client_secret",
            "redirect_uri": "https://<patina-hostname>/auth/callback",
            "role_claim": "roles",
        },
    },
    "syslog": {"host": "127.0.0.1", "port": 5514, "protocol": "udp"},
    "email": {
        "method": "smtp",
        "from": "patina@example.org",
        "to": ["netops@example.org"],
        "smtp": {"host": "smtp.example.org", "port": 25, "auth": "none"},
    },
    "compliance": {"nightly_cron": "0 2 * * *", "poll_minutes": 5},
    "push": {
        "revert_timer_default_minutes": 5,
        "revert_timer_min_minutes": 3,
        "revert_timer_max_minutes": 15,
        "max_devices_per_request": 10,
        "max_backup_age_hours": 24,
    },
}


def write_yaml(path: Path, data: Any) -> None:
    path.write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")


@pytest.fixture
def settings_data() -> dict[str, Any]:
    return copy.deepcopy(VALID_SETTINGS)


@pytest.fixture
def config_dir(tmp_path: Path, settings_data: dict[str, Any]) -> Path:
    d = tmp_path / "config"
    d.mkdir()
    write_yaml(d / "settings.yaml", settings_data)
    write_yaml(d / "push_allowlist.yaml", {"devices": []})
    write_yaml(d / "protected_devices.yaml", {"devices": ["core-1", "core-2"]})
    return d


@pytest.fixture
def make_env(tmp_path: Path, config_dir: Path) -> Callable[..., dict[str, str]]:
    def _make(**extra: str) -> dict[str, str]:
        env = {"PATINA_CONFIG_DIR": str(config_dir), "PATINA_DB_PATH": str(tmp_path / "p.db")}
        env.update(extra)
        return env

    return _make


@pytest.fixture
def app_config(make_env: Callable[..., dict[str, str]]) -> AppConfig:
    return load_config(make_env())


@pytest.fixture
def migrated_config(app_config: AppConfig) -> AppConfig:
    from app.migrate import upgrade

    upgrade(app_config.db_path)
    return app_config
