"""The app must refuse to start if any setting is missing or invalid."""

from __future__ import annotations

import os
import re
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from app.settings import SettingsError, load_config, parse_push_enabled
from tests.conftest import write_yaml

REPO = Path(__file__).resolve().parent.parent

Env = Callable[..., dict[str, str]]

# Secret-file paths must be absolute POSIX paths (they live in the container).
posix_only = pytest.mark.skipif(os.name != "posix", reason="needs POSIX absolute paths")


def _rewrite(config_dir: Path, data: dict[str, Any]) -> None:
    write_yaml(config_dir / "settings.yaml", data)


def test_valid_config_loads(make_env: Env) -> None:
    cfg = load_config(make_env())
    assert cfg.settings.syslog.protocol == "udp"
    assert cfg.settings.email.from_address == "patina@example.org"
    assert cfg.protected_devices == frozenset({"core-1", "core-2"})
    assert cfg.push_allowlist == frozenset()


def test_config_is_frozen(make_env: Env) -> None:
    cfg = load_config(make_env())
    with pytest.raises(Exception):  # noqa: B017 - pydantic raises ValidationError
        cfg.settings.push.max_devices_per_request = 50  # type: ignore[misc]


@pytest.mark.parametrize("name", ["settings.yaml", "push_allowlist.yaml", "protected_devices.yaml"])
def test_missing_file_refused(make_env: Env, config_dir: Path, name: str) -> None:
    (config_dir / name).unlink()
    with pytest.raises(SettingsError, match="file not found"):
        load_config(make_env())


def test_empty_file_refused(make_env: Env, config_dir: Path) -> None:
    (config_dir / "settings.yaml").write_text("", encoding="utf-8")
    with pytest.raises(SettingsError, match="empty"):
        load_config(make_env())


def test_invalid_yaml_refused(make_env: Env, config_dir: Path) -> None:
    (config_dir / "settings.yaml").write_text("oxidized: [unclosed", encoding="utf-8")
    with pytest.raises(SettingsError, match="not valid YAML"):
        load_config(make_env())


@pytest.mark.parametrize("section", ["oxidized", "auth", "syslog", "email", "compliance", "push"])
def test_missing_section_refused(
    make_env: Env, config_dir: Path, settings_data: dict[str, Any], section: str
) -> None:
    del settings_data[section]
    _rewrite(config_dir, settings_data)
    with pytest.raises(SettingsError, match=section):
        load_config(make_env())


def test_unknown_key_refused(
    make_env: Env, config_dir: Path, settings_data: dict[str, Any]
) -> None:
    settings_data["push"]["push_enabled"] = True  # must come from env, not the file
    _rewrite(config_dir, settings_data)
    with pytest.raises(SettingsError, match=r"push\.push_enabled"):
        load_config(make_env())


@pytest.mark.parametrize(
    ("path", "value", "match"),
    [
        (("syslog", "port"), "514", "syslog.port"),
        (("syslog", "port"), 70000, "syslog.port"),
        (("syslog", "protocol"), "tls", "syslog.protocol"),
        (("syslog", "host"), "<syslog-host>", "placeholder"),
        (("syslog", "host"), "bad host!", "syslog.host"),
        (("oxidized", "api_url"), "not a url", "oxidized.api_url"),
        (("oxidized", "repo_path"), "relative/path", "absolute"),
        (("email", "from"), "patina@<domain>", "placeholder"),
        (("email", "to"), [], "email.to"),
        (("email", "method"), "carrier-pigeon", "email.method"),
        (("compliance", "nightly_cron"), "every night", "cron"),
        (("compliance", "poll_minutes"), 0, "poll_minutes"),
        (("auth", "local", "enabled"), "yes please", "auth.local.enabled"),
    ],
)
def test_invalid_value_refused(
    make_env: Env,
    config_dir: Path,
    settings_data: dict[str, Any],
    path: tuple[str, ...],
    value: Any,
    match: str,
) -> None:
    target = settings_data
    for key in path[:-1]:
        target = target[key]
    target[path[-1]] = value
    _rewrite(config_dir, settings_data)
    with pytest.raises(SettingsError, match=match):
        load_config(make_env())


def test_error_messages_do_not_echo_values(
    make_env: Env, config_dir: Path, settings_data: dict[str, Any]
) -> None:
    settings_data["syslog"]["host"] = "S3CRET-LOOKING value"
    _rewrite(config_dir, settings_data)
    with pytest.raises(SettingsError) as info:
        load_config(make_env())
    assert "S3CRET" not in str(info.value)


# --- push limits ------------------------------------------------------------


@pytest.mark.parametrize(
    ("lo", "default", "hi"),
    [(3, 2, 15), (3, 16, 15), (10, 5, 5), (0, 5, 15)],
)
def test_revert_timer_limits_must_be_ordered(
    make_env: Env, config_dir: Path, settings_data: dict[str, Any], lo: int, default: int, hi: int
) -> None:
    settings_data["push"].update(
        revert_timer_min_minutes=lo,
        revert_timer_default_minutes=default,
        revert_timer_max_minutes=hi,
    )
    _rewrite(config_dir, settings_data)
    with pytest.raises(SettingsError, match=r"revert_timer|revert timer"):
        load_config(make_env())


@pytest.mark.parametrize("value", [0, 11, 100])
def test_max_devices_per_request_capped_at_ten(
    make_env: Env, config_dir: Path, settings_data: dict[str, Any], value: int
) -> None:
    # Safety requirement 9: a request can target at most 10 devices.
    settings_data["push"]["max_devices_per_request"] = value
    _rewrite(config_dir, settings_data)
    with pytest.raises(SettingsError, match=r"max_devices_per_request"):
        load_config(make_env())


def test_max_backup_age_cannot_exceed_24h(
    make_env: Env, config_dir: Path, settings_data: dict[str, Any]
) -> None:
    settings_data["push"]["max_backup_age_hours"] = 48
    _rewrite(config_dir, settings_data)
    with pytest.raises(SettingsError, match=r"max_backup_age_hours"):
        load_config(make_env())


# --- PUSH_ENABLED (safety requirement 3) ------------------------------------


def test_push_disabled_by_default(make_env: Env) -> None:
    env = make_env()
    assert "PUSH_ENABLED" not in env
    assert load_config(env).push_enabled is False


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("true", True),
        ("TRUE", True),
        ("false", False),
        (" false ", False),
        ("", False),
        (None, False),
    ],
)
def test_parse_push_enabled(raw: str | None, expected: bool) -> None:
    assert parse_push_enabled(raw) is expected


@pytest.mark.parametrize("raw", ["1", "yes", "on", "enabled", "tru"])
def test_ambiguous_push_enabled_refused(make_env: Env, raw: str) -> None:
    with pytest.raises(SettingsError, match="PUSH_ENABLED"):
        load_config(make_env(PUSH_ENABLED=raw))


# --- auth -------------------------------------------------------------------


def test_no_login_method_refused(
    make_env: Env, config_dir: Path, settings_data: dict[str, Any]
) -> None:
    settings_data["auth"]["local"]["enabled"] = False
    _rewrite(config_dir, settings_data)
    with pytest.raises(SettingsError, match="at least one"):
        load_config(make_env())


def _enable_oidc(settings_data: dict[str, Any], secret: Path) -> None:
    settings_data["auth"]["oidc"] = {
        "enabled": True,
        "issuer": "https://idp.example.org/v2.0",
        "client_id": "11111111-2222-3333-4444-555555555555",
        "client_secret_file": secret.as_posix(),
        "redirect_uri": "https://patina.example.org/auth/callback",
        "role_claim": "roles",
    }


def test_oidc_disabled_ignores_placeholders(make_env: Env) -> None:
    # VALID_SETTINGS has <placeholders> in the disabled oidc block.
    assert load_config(make_env()).settings.auth.oidc.enabled is False


def test_oidc_enabled_with_placeholders_refused(
    make_env: Env, config_dir: Path, settings_data: dict[str, Any]
) -> None:
    settings_data["auth"]["oidc"]["enabled"] = True
    _rewrite(config_dir, settings_data)
    with pytest.raises(SettingsError, match="OIDC"):
        load_config(make_env())


@posix_only
def test_oidc_issuer_must_be_https(
    make_env: Env, config_dir: Path, settings_data: dict[str, Any], tmp_path: Path
) -> None:
    secret = tmp_path / "oidc_secret"
    secret.write_text("x", encoding="utf-8")
    _enable_oidc(settings_data, secret)
    settings_data["auth"]["oidc"]["issuer"] = "http://idp.example.org/v2.0"
    _rewrite(config_dir, settings_data)
    with pytest.raises(SettingsError, match="https"):
        load_config(make_env())


@posix_only
def test_oidc_secret_file_must_exist(
    make_env: Env, config_dir: Path, settings_data: dict[str, Any], tmp_path: Path
) -> None:
    secret = tmp_path / "missing_secret"
    _enable_oidc(settings_data, secret)
    _rewrite(config_dir, settings_data)
    with pytest.raises(SettingsError, match=r"auth\.oidc\.client_secret_file"):
        load_config(make_env())


@posix_only
def test_oidc_enabled_valid(
    make_env: Env, config_dir: Path, settings_data: dict[str, Any], tmp_path: Path
) -> None:
    secret = tmp_path / "oidc_secret"
    secret.write_text("not-a-real-secret", encoding="utf-8")
    _enable_oidc(settings_data, secret)
    _rewrite(config_dir, settings_data)
    cfg = load_config(make_env())
    assert cfg.settings.auth.oidc.enabled
    # The secret's value is never read into the settings object.
    assert "not-a-real-secret" not in repr(cfg)


# --- email ------------------------------------------------------------------


def test_graph_needs_oauth2(make_env: Env, config_dir: Path, settings_data: dict[str, Any]) -> None:
    settings_data["email"]["method"] = "graph"
    _rewrite(config_dir, settings_data)
    with pytest.raises(SettingsError, match="oauth2"):
        load_config(make_env())


def test_smtp_method_needs_smtp_section(
    make_env: Env, config_dir: Path, settings_data: dict[str, Any]
) -> None:
    del settings_data["email"]["smtp"]
    _rewrite(config_dir, settings_data)
    with pytest.raises(SettingsError, match="smtp"):
        load_config(make_env())


def test_smtp_password_needs_username(
    make_env: Env, config_dir: Path, settings_data: dict[str, Any]
) -> None:
    settings_data["email"]["smtp"]["auth"] = "password"
    _rewrite(config_dir, settings_data)
    with pytest.raises(SettingsError, match="username"):
        load_config(make_env())


def test_smtp_oauth2_secret_must_exist(
    make_env: Env, config_dir: Path, settings_data: dict[str, Any]
) -> None:
    settings_data["email"]["smtp"]["auth"] = "oauth2"
    settings_data["email"]["oauth2"] = {
        "tenant_id": "t",
        "client_id": "c",
        "client_secret_file": "/nonexistent/patina/email_client_secret",
    }
    _rewrite(config_dir, settings_data)
    with pytest.raises(SettingsError, match=r"email\.oauth2\.client_secret_file"):
        load_config(make_env())


def test_smtp_password_file_must_exist(
    make_env: Env, config_dir: Path, settings_data: dict[str, Any]
) -> None:
    settings_data["email"]["smtp"].update(
        auth="password", username="patina", password_file="/nonexistent/patina/smtp_password"
    )
    _rewrite(config_dir, settings_data)
    with pytest.raises(SettingsError, match=r"email\.smtp\.password_file"):
        load_config(make_env())


# --- device lists -----------------------------------------------------------


@pytest.mark.parametrize(
    "devices",
    [["sw1", "sw1"], ["has space"], [""], "sw1"],
)
def test_bad_device_list_refused(make_env: Env, config_dir: Path, devices: Any) -> None:
    write_yaml(config_dir / "push_allowlist.yaml", {"devices": devices})
    with pytest.raises(SettingsError, match=r"push_allowlist\.yaml"):
        load_config(make_env())


def test_device_list_unknown_key_refused(make_env: Env, config_dir: Path) -> None:
    write_yaml(config_dir / "protected_devices.yaml", {"devices": [], "all": True})
    with pytest.raises(SettingsError, match=r"protected_devices\.yaml"):
        load_config(make_env())


# --- the example files in the repo stay valid --------------------------------


@posix_only
def test_repo_examples_are_valid_once_filled_in(make_env: Env, config_dir: Path) -> None:
    text = (REPO / "config" / "settings.example.yaml").read_text(encoding="utf-8")
    # The unfilled example must be refused...
    (config_dir / "settings.yaml").write_text(text, encoding="utf-8")
    with pytest.raises(SettingsError, match="placeholder"):
        load_config(make_env())
    # ...and accepted once placeholders are filled and the email secret exists.
    secret_dir = config_dir / "secrets"
    secret_dir.mkdir()
    (secret_dir / "email_client_secret").write_text("x", encoding="utf-8")
    filled = re.sub(r"<[^<>]+>", "example", text)
    filled = filled.replace("patina@example", "patina@example.org")
    filled = filled.replace("[example]", "[netops@example.org]")
    secret_path = (secret_dir / "email_client_secret").resolve().as_posix()
    filled = filled.replace("/run/secrets/email_client_secret", secret_path)
    (config_dir / "settings.yaml").write_text(filled, encoding="utf-8")
    for name in ("push_allowlist", "protected_devices"):
        example = (REPO / "config" / f"{name}.example.yaml").read_text(encoding="utf-8")
        (config_dir / f"{name}.yaml").write_text(example, encoding="utf-8")
    cfg = load_config(make_env())
    assert cfg.settings.email.method == "graph"
    assert "SW_Dawg" in cfg.protected_devices
    assert cfg.push_allowlist == frozenset()
