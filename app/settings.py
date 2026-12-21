"""Deployment settings: loaded once at startup, validated, then frozen.

Three YAML files live in the deployment's config directory (outside git):

* ``settings.yaml``          general settings (see config/settings.example.yaml)
* ``push_allowlist.yaml``    hostnames that may ever be pushed to
* ``protected_devices.yaml`` hostnames that are never pushed to, even if allowlisted

Nothing here can be changed from the UI; a change means editing the file on the
host and restarting. If anything is missing or invalid the app refuses to start.

Secret values are never read into these objects. Only the *paths* of Docker
secret files are kept, and the files are checked to exist at startup.
"""

from __future__ import annotations

import ipaddress
import os
import re
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Annotated, Any, Literal, Self

import yaml
from pydantic import (
    AfterValidator,
    AnyHttpUrl,
    BaseModel,
    ConfigDict,
    Field,
    StrictBool,
    StrictInt,
    ValidationError,
    model_validator,
)

SETTINGS_FILE = "settings.yaml"
ALLOWLIST_FILE = "push_allowlist.yaml"
PROTECTED_FILE = "protected_devices.yaml"

DEFAULT_CONFIG_DIR = "/etc/patina"
DEFAULT_DB_PATH = "/data/patina/patina.db"

# Hard ceiling from the safety requirements (#9). Settings may lower it, never raise it.
MAX_DEVICES_PER_REQUEST_CEILING = 10


class SettingsError(Exception):
    """Raised when deployment config is missing or invalid. The app must not start."""


# --- field validators -------------------------------------------------------

_PLACEHOLDER = re.compile(r"<[^<>]*>")
_HOST_LABEL = re.compile(r"^(?!-)[A-Za-z0-9-]{1,63}(?<!-)$")
_EMAIL = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
_CRON_FIELD = re.compile(r"^[0-9*/,\-]+$")
_DEVICE_NAME = re.compile(r"^\S+$")


def _no_placeholder(value: str) -> str:
    if _PLACEHOLDER.search(value):
        raise ValueError("still contains an unfilled <placeholder>")
    return value


def _hostname_or_ip(value: str) -> str:
    _no_placeholder(value)
    try:
        ipaddress.ip_address(value)
        return value
    except ValueError:
        pass
    labels = value.rstrip(".").split(".")
    if len(value) > 253 or not all(_HOST_LABEL.match(label) for label in labels):
        raise ValueError("is not a valid hostname or IP address")
    return value


def _email(value: str) -> str:
    _no_placeholder(value)
    if not _EMAIL.match(value):
        raise ValueError("is not a valid email address")
    return value


def _url(value: AnyHttpUrl) -> AnyHttpUrl:
    _no_placeholder(str(value))
    return value


def _https_url(value: AnyHttpUrl) -> AnyHttpUrl:
    _url(value)
    if value.scheme != "https":
        raise ValueError("must use https")
    return value


def _absolute_path(value: str) -> str:
    _no_placeholder(value)
    if not value.startswith("/"):
        raise ValueError("must be an absolute path")
    return value


def _cron(value: str) -> str:
    fields = value.split()
    if len(fields) != 5 or not all(_CRON_FIELD.match(f) for f in fields):
        raise ValueError("must be a 5-field cron expression")
    return value


def _nonempty(value: str) -> str:
    _no_placeholder(value)
    if not value.strip():
        raise ValueError("must not be empty")
    return value


Host = Annotated[str, AfterValidator(_hostname_or_ip)]
Email = Annotated[str, AfterValidator(_email)]
Url = Annotated[AnyHttpUrl, AfterValidator(_url)]
HttpsUrl = Annotated[AnyHttpUrl, AfterValidator(_https_url)]
AbsPath = Annotated[str, AfterValidator(_absolute_path)]
Text = Annotated[str, AfterValidator(_nonempty)]
Port = Annotated[StrictInt, Field(ge=1, le=65535)]


class _Model(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


# --- settings.yaml ----------------------------------------------------------


class OxidizedSettings(_Model):
    api_url: Url
    repo_path: AbsPath


class LocalAuthSettings(_Model):
    enabled: StrictBool


class OIDCSettings(_Model):
    """Fields are only validated when ``enabled`` is true; unused placeholders are fine."""

    enabled: StrictBool
    issuer: str | None = None
    client_id: str | None = None
    client_secret_file: str | None = None
    redirect_uri: str | None = None
    role_claim: str | None = None

    @model_validator(mode="after")
    def _check_enabled(self) -> Self:
        if not self.enabled:
            return self
        try:
            _EnabledOIDC.model_validate(self.model_dump(exclude={"enabled"}))
        except ValidationError as exc:
            problems = "; ".join(
                f"{'.'.join(str(p) for p in e['loc'])}: {e['msg']}"
                for e in exc.errors(include_input=False, include_url=False)
            )
            raise ValueError(f"enabled OIDC settings are invalid ({problems})") from None
        return self


class _EnabledOIDC(_Model):
    issuer: HttpsUrl
    client_id: Text
    client_secret_file: AbsPath
    redirect_uri: HttpsUrl
    role_claim: Text


class AuthSettings(_Model):
    local: LocalAuthSettings
    oidc: OIDCSettings

    @model_validator(mode="after")
    def _one_method(self) -> Self:
        if not (self.local.enabled or self.oidc.enabled):
            raise ValueError("at least one of auth.local and auth.oidc must be enabled")
        return self


class SyslogSettings(_Model):
    host: Host
    port: Port
    protocol: Literal["udp", "tcp"]


class SmtpSettings(_Model):
    host: Host
    port: Port
    auth: Literal["none", "password", "oauth2"]
    username: Text | None = None
    password_file: AbsPath | None = None

    @model_validator(mode="after")
    def _password_fields(self) -> Self:
        if self.auth == "password" and (self.username is None or self.password_file is None):
            raise ValueError("auth: password needs username and password_file")
        return self


class OAuth2Settings(_Model):
    tenant_id: Text
    client_id: Text
    client_secret_file: AbsPath


class EmailSettings(_Model):
    model_config = ConfigDict(extra="forbid", frozen=True, populate_by_name=True)

    method: Literal["smtp", "graph"]
    from_address: Email = Field(alias="from")
    to: Annotated[list[Email], Field(min_length=1)]
    smtp: SmtpSettings | None = None
    oauth2: OAuth2Settings | None = None

    @model_validator(mode="after")
    def _method_fields(self) -> Self:
        if self.method == "smtp" and self.smtp is None:
            raise ValueError("method: smtp needs an smtp section")
        needs_oauth2 = self.method == "graph" or (
            self.smtp is not None and self.method == "smtp" and self.smtp.auth == "oauth2"
        )
        if needs_oauth2 and self.oauth2 is None:
            raise ValueError("this email method needs an oauth2 section")
        return self


class ComplianceSettings(_Model):
    nightly_cron: Annotated[str, AfterValidator(_cron)]
    poll_minutes: Annotated[StrictInt, Field(ge=1, le=60)]


class PushSettings(_Model):
    revert_timer_default_minutes: Annotated[StrictInt, Field(ge=1)]
    revert_timer_min_minutes: Annotated[StrictInt, Field(ge=1)]
    revert_timer_max_minutes: Annotated[StrictInt, Field(ge=1, le=60)]
    max_devices_per_request: Annotated[StrictInt, Field(ge=1, le=MAX_DEVICES_PER_REQUEST_CEILING)]
    max_backup_age_hours: Annotated[StrictInt, Field(ge=1, le=24)]

    @model_validator(mode="after")
    def _timer_order(self) -> Self:
        lo, default, hi = (
            self.revert_timer_min_minutes,
            self.revert_timer_default_minutes,
            self.revert_timer_max_minutes,
        )
        if not lo <= default <= hi:
            raise ValueError(
                "revert timer must satisfy min <= default <= max "
                f"(got min={lo}, default={default}, max={hi})"
            )
        return self


class Settings(_Model):
    oxidized: OxidizedSettings
    auth: AuthSettings
    syslog: SyslogSettings
    email: EmailSettings
    compliance: ComplianceSettings
    push: PushSettings

    def secret_files(self) -> list[tuple[str, str]]:
        """(setting name, path) for every Docker secret the enabled features need."""
        files: list[tuple[str, str]] = []
        if self.auth.oidc.enabled and self.auth.oidc.client_secret_file:
            files.append(("auth.oidc.client_secret_file", self.auth.oidc.client_secret_file))
        smtp = self.email.smtp
        uses_oauth2 = self.email.method == "graph" or (
            self.email.method == "smtp" and smtp is not None and smtp.auth == "oauth2"
        )
        if uses_oauth2 and self.email.oauth2 is not None:
            files.append(("email.oauth2.client_secret_file", self.email.oauth2.client_secret_file))
        if self.email.method == "smtp" and smtp is not None and smtp.password_file:
            files.append(("email.smtp.password_file", smtp.password_file))
        return files


# --- device lists -----------------------------------------------------------


def _device_name(value: str) -> str:
    if not _DEVICE_NAME.match(value):
        raise ValueError("device names must be non-empty and contain no whitespace")
    return value


class DeviceList(_Model):
    devices: list[Annotated[str, AfterValidator(_device_name)]]

    @model_validator(mode="after")
    def _no_duplicates(self) -> Self:
        if len(set(self.devices)) != len(self.devices):
            raise ValueError("device list contains duplicates")
        return self


# --- loading ----------------------------------------------------------------


@dataclass(frozen=True)
class AppConfig:
    """Everything read at startup. Built once by :func:`load_config` and never mutated."""

    settings: Settings
    push_allowlist: frozenset[str]
    protected_devices: frozenset[str]
    push_enabled: bool
    db_path: Path
    config_dir: Path


def parse_push_enabled(raw: str | None) -> bool:
    """PUSH_ENABLED defaults to false. Only the exact words true/false are accepted."""
    if raw is None or raw.strip() == "":
        return False
    value = raw.strip().lower()
    if value == "true":
        return True
    if value == "false":
        return False
    raise SettingsError("PUSH_ENABLED must be 'true' or 'false'")


def _read_yaml(path: Path) -> Any:
    if not path.is_file():
        raise SettingsError(f"{path}: file not found")
    try:
        with path.open(encoding="utf-8") as fh:
            return yaml.safe_load(fh)
    except yaml.YAMLError as exc:
        raise SettingsError(f"{path}: not valid YAML ({exc.__class__.__name__})") from None


def _format_errors(path: Path, exc: ValidationError) -> str:
    # Input values are deliberately left out of the message.
    lines = [f"{path}: invalid settings"]
    for err in exc.errors(include_input=False, include_url=False):
        loc = ".".join(str(p) for p in err["loc"]) or "(top level)"
        lines.append(f"  {loc}: {err['msg']}")
    return "\n".join(lines)


def _validate[M: BaseModel](model: type[M], path: Path, data: Any) -> M:
    if data is None:
        raise SettingsError(f"{path}: file is empty")
    try:
        return model.model_validate(data)
    except ValidationError as exc:
        raise SettingsError(_format_errors(path, exc)) from None


def _check_secret_files(settings: Settings) -> None:
    missing = [
        f"  {name}: {path} is missing or empty"
        for name, path in settings.secret_files()
        if not (Path(path).is_file() and Path(path).stat().st_size > 0)
    ]
    if missing:
        raise SettingsError("secret files not found:\n" + "\n".join(missing))


def load_config(env: Mapping[str, str] | None = None) -> AppConfig:
    """Read and validate all deployment config. Raises SettingsError on any problem."""
    env = os.environ if env is None else env
    config_dir = Path(env.get("PATINA_CONFIG_DIR", DEFAULT_CONFIG_DIR))
    db_path = Path(env.get("PATINA_DB_PATH", DEFAULT_DB_PATH))

    settings_path = config_dir / SETTINGS_FILE
    settings = _validate(Settings, settings_path, _read_yaml(settings_path))

    allow_path = config_dir / ALLOWLIST_FILE
    allowlist = _validate(DeviceList, allow_path, _read_yaml(allow_path))
    protected_path = config_dir / PROTECTED_FILE
    protected = _validate(DeviceList, protected_path, _read_yaml(protected_path))

    _check_secret_files(settings)
    push_enabled = parse_push_enabled(env.get("PUSH_ENABLED"))

    return AppConfig(
        settings=settings,
        push_allowlist=frozenset(allowlist.devices),
        protected_devices=frozenset(protected.devices),
        push_enabled=push_enabled,
        db_path=db_path,
        config_dir=config_dir,
    )
