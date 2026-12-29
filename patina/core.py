"""Shared state, and the operations that join the database, the vault and the drivers."""

from __future__ import annotations

import json
import logging
import threading
import time
from collections import OrderedDict
from pathlib import Path

import asyncssh
import jinja2
import jinja2.sandbox
import regex

from . import diffing, keystore, textproc
from .driver import RE_TIMEOUT, Driver, DriverError, Registry, compile_re
from .errors import PolicyError
from .ops import Capture, startup_differs
from .secret import Secret, wipe
from .session import DeviceSession, Timeouts
from .transport import Target

log = logging.getLogger("patina")

EVENTS = {
    "config_changed": "A config changed outside Patina",
    "backup_failed": "Backups failed",
    "push_failed": "A push or restore had failures",
    "compliance_failed": "A device broke a compliance rule",
    "host_key_changed": "An SSH host key changed",
    "unsaved_config": "Running and startup config differ",
}


class Core:
    def __init__(self, home: Path, demo: bool = False):
        from .db import Database

        self.home, self.demo = home, demo
        home.mkdir(parents=True, exist_ok=True)
        self.db = Database(home / "patina.db")
        try:
            self.vault, self.key = keystore.unlock(home, self.db)
        except BaseException:
            self.db.close()
            raise
        self._update_keys()
        (home / "drivers").mkdir(exist_ok=True)
        self.registry = Registry(home / "drivers")
        self.masker = textproc.Masker(self.vault.mask_key)
        self._masked: OrderedDict[int, str] = OrderedDict()
        self._masked_lock = threading.Lock()
        self._seed()

    def seal_key(self, key: asyncssh.SSHKey) -> dict:
        """The columns for a private key. It is stored without a passphrase, because the vault already encrypts it, and a
        passphrase kept next to it would only be one more secret to lose."""
        buf = bytearray(key.export_private_key())
        try:
            return {"private_key": self.vault.seal(buf, "cred:private_key"), "key_passphrase": None,
                    "public_key": key.export_public_key().decode().strip()}  # fmt: skip
        finally:
            wipe(buf)

    def _update_keys(self) -> None:
        """Patina 1.0 did not record the public half, and kept the passphrase."""
        for c in self.db.all("SELECT * FROM credentials WHERE private_key IS NOT NULL AND public_key=''"):
            try:
                phrase = self.vault.unseal(c["key_passphrase"], "cred:key_passphrase") if c["key_passphrase"] else None
                with self.secrets(c)[2].use() as k:
                    key = asyncssh.import_private_key(k, phrase)
                self.db.update("credentials", c["id"], **self.seal_key(key))
            except (asyncssh.KeyImportError, asyncssh.KeyEncryptionError) as exc:
                log.warning("the key in credential %s cannot be read: %s", c["name"], exc)

    def _seed(self) -> None:
        from .compliance import STARTER_RULES
        from .frameworks import link_starter_rules

        if self.db.setting("_seeded") and not self.db.setting("_controls_linked"):
            link_starter_rules(self)
            self.db.set_setting("_controls_linked", True)
        if self.db.setting("_seeded"):
            return
        with self.db.tx():
            for r in STARTER_RULES:
                self.db.insert("rules", **{**r, "platforms": json.dumps(r["platforms"])})
            self.db.insert("schedules", name="Nightly backup", cron="0 2 * * *", target=json.dumps({"all": True}), enabled=1)
            link_starter_rules(self)
            self.db.set_setting("_controls_linked", True)
            self.db.set_setting("_seeded", True)

    # -- drivers ----------------------------------------------------------------------------

    def driver(self, platform: str) -> Driver:
        return self.registry.get(platform)

    def reload_drivers(self) -> list[str]:
        self.registry.reload()
        with self._masked_lock:
            self._masked.clear()
        return self.registry.problems

    # -- devices ------------------------------------------------------------------------------

    def device(self, device_id: int) -> dict:
        d = self.db.one("SELECT * FROM devices WHERE id=?", device_id)
        if not d:
            raise KeyError(f"No device with id {device_id}")
        return d

    def select(self, target: dict) -> list[int]:
        """Resolve a target such as {"all": true} or {"group_ids": [1], "tags": ["x"]} to enabled devices."""
        if target.get("all"):
            return [r["id"] for r in self.db.all("SELECT id FROM devices WHERE enabled=1 ORDER BY name")]
        ids: set[int] = set()
        for key, sql in (
            ("device_ids", "SELECT id FROM devices WHERE enabled=1 AND id=?"),
            ("group_ids", "SELECT id FROM devices WHERE enabled=1 AND group_id=?"),
            ("sites", "SELECT id FROM devices WHERE enabled=1 AND site=?"),
            ("platforms", "SELECT id FROM devices WHERE enabled=1 AND platform=?"),
            ("tags", "SELECT d.id FROM devices d JOIN device_tags t ON t.device_id=d.id WHERE d.enabled=1 AND t.tag=?"),
        ):
            for value in target.get(key) or []:
                ids.update(r["id"] for r in self.db.all(sql, value))
        if not ids:
            return []
        names = {r["id"]: r["name"].lower() for r in self.db.all("SELECT id, name FROM devices")}
        return sorted(ids, key=lambda i: names.get(i, ""))

    def variables(self, d: dict, shared: dict | None = None, own: dict | None = None) -> dict:
        """Template variables. The most specific value wins: shared, then group, then device, then this push."""
        g = self.db.one("SELECT name, vars FROM groups WHERE id=?", d["group_id"]) if d["group_id"] else None
        base = {"name": d["name"], "host": d["host"], "hostname": d["hostname"] or d["name"], "site": d["site"],
                "platform": d["platform"], "group": g["name"] if g else "", "model": d["model"], "version": d["version"]}  # fmt: skip
        return {**(shared or {}), **(json.loads(g["vars"]) if g else {}), **json.loads(d["vars"]), **(own or {}),
                **base, "device": base}  # fmt: skip

    # -- credentials and sessions -------------------------------------------------------------

    def credential(self, d: dict) -> dict:
        g = self.db.one("SELECT credential_id FROM groups WHERE id=?", d["group_id"]) if d["group_id"] else None
        cid = d["credential_id"] or (g and g["credential_id"]) or self.db.setting("default_credential_id")
        c = self.db.one("SELECT * FROM credentials WHERE id=?", cid) if cid else None
        if not c:
            raise PolicyError(f"{d['name']} has no credential.",
                              "Set one on the device or its group, or choose a default under Settings.")  # fmt: skip
        return c

    def secrets(self, c: dict) -> list[Secret | None]:
        """Password, enable password and private key, all still encrypted until the login needs them."""
        def one(col: str) -> Secret | None:
            blob = c[col]
            return Secret(lambda: self.vault.unseal_secret(blob, f"cred:{col}")) if blob else None

        return [one(col) for col in ("password", "enable", "private_key")]

    def target(self, d: dict) -> Target:
        c = self.credential(d)
        g = self.db.one("SELECT allow_legacy, allow_telnet FROM groups WHERE id=?", d["group_id"]) if d["group_id"] else {}
        if d["protocol"] == "telnet" and not (d["allow_telnet"] or (g or {}).get("allow_telnet")):
            raise PolicyError(f"Telnet is not allowed for {d['name']}.",
                              "Telnet sends passwords in clear text. To accept that, turn on Allow Telnet for the device "
                              "or its group.")  # fmt: skip

        return Target(d["host"], d["port"], d["protocol"], c["username"], *self.secrets(c),
                      bool(d["allow_legacy"] or (g or {}).get("allow_legacy")), float(self.db.setting("connect_timeout")))  # fmt: skip

    def check_host_key(self, host: str, port: int, alg: str, fp: str, key: str) -> str | None:
        """Trust on first use. A different key later is refused until an admin accepts it."""
        with self.db.tx():
            row = self.db.one("SELECT * FROM host_keys WHERE host=? AND port=?", host, port)
            now = time.time()
            if not row:
                self.db.insert("host_keys", host=host, port=port, algorithm=alg, fingerprint=fp, public_key=key, first_seen=now)
                return None
            if row["fingerprint"] == fp:
                if row["new_fingerprint"]:
                    self.db.update("host_keys", row["id"], new_algorithm=None, new_fingerprint=None, new_key=None, new_seen=None)
                return None
            self.db.update("host_keys", row["id"], new_algorithm=alg, new_fingerprint=fp, new_key=key, new_seen=now)
            return row["fingerprint"]

    def session(self, d: dict) -> DeviceSession:
        t = self.target(d)
        silence = float(self.db.setting("silence_timeout"))
        known = self.db.val("SELECT algorithm FROM host_keys WHERE host=? AND port=?", d["host"], d["port"])
        return DeviceSession(self.driver(d["platform"]), t, self.check_host_key, known,
                             Timeouts(silence, max(300.0, silence * 4), max(40.0, silence)))  # fmt: skip

    # -- configs ------------------------------------------------------------------------------

    def config(self, config_id: int) -> dict:
        c = self.db.one("SELECT * FROM configs WHERE id=?", config_id)
        if not c:
            raise KeyError(f"No config version {config_id}. Retention may have removed it.")
        return c

    def raw(self, cfg: dict | int) -> str:
        cfg = self.config(cfg) if isinstance(cfg, int) else cfg
        return self.vault.unseal_text(cfg["body"], "config")

    def masked(self, config_id: int) -> str:
        with self._masked_lock:
            if config_id in self._masked:
                self._masked.move_to_end(config_id)
                return self._masked[config_id]
        cfg = self.config(config_id)
        text = self.mask(cfg["platform"], self.raw(cfg))
        with self._masked_lock:
            self._masked[config_id] = text
            while len(self._masked) > 4000:
                self._masked.popitem(last=False)
        return text

    def mask(self, platform: str, text: str) -> str:
        try:
            return self.masker.mask(self.driver(platform), text)
        except (DriverError, TimeoutError):
            # Never fall back to showing the raw text.
            return "(This text cannot be masked safely, because its platform driver is missing or failing.)\n"

    def filters(self, platform: str) -> list[regex.Pattern]:
        rows = self.db.all("SELECT pattern FROM filters WHERE enabled=1 AND platform IN ('', ?)", platform)
        return [compile_re(r["pattern"]) for r in rows]

    def normalized(self, platform: str, text: str) -> str:
        """Noise removed. Filters the user has switched off are honoured by the driver copy below."""
        drv = self.driver(platform)
        off = {r["pattern"] for r in self.db.all("SELECT pattern FROM filters WHERE enabled=0 AND platform=?", platform)}
        if not off:
            return textproc.normalize(drv, text, self.filters(platform))
        keep = Driver({**drv.data, "noise": [p for p in drv.data["noise"] if p not in off]})
        return textproc.normalize(keep, text, self.filters(platform))

    def store_config(self, d: dict, kind: str, text: str, origin: str, job_id: int | None) -> dict:
        """Store a version if it really differs from the last one. Returns what happened."""
        now = time.time()
        new = self.normalized(d["platform"], text)
        ref = self.db.val(f"SELECT {kind}_id FROM devices WHERE id=?", d["id"])
        last = self.db.one("SELECT * FROM configs WHERE id=?", ref) if ref else None
        added = removed = 0
        cause = "first"
        if last:
            old = self.normalized(d["platform"], self.raw(last))
            if old == new:
                self.db.update("configs", last["id"], seen_at=now)
                return {"id": last["id"], "changed": False, "cause": "", "previous_id": last["id"]}
            added, removed = diffing.counts(old, new)
            cause = "patina" if origin in ("push", "restore") else "external"
        with self.db.tx():
            cid = self.db.insert("configs", device_id=d["id"], kind=kind, created_at=now, seen_at=now,
                                 body=self.vault.seal_text(text, "config"), lines=text.count("\n"), size=len(text.encode()),
                                 platform=d["platform"], origin=origin, cause=cause, added=added, removed=removed,
                                 job_id=job_id)  # fmt: skip
            self.db.update("devices", d["id"], **{f"{kind}_id": cid})
            if last and kind == "running":
                self.db.update("devices", d["id"], last_change=now)
        return {"id": cid, "changed": bool(last), "cause": cause, "previous_id": last["id"] if last else None,
                "added": added, "removed": removed}  # fmt: skip

    def store_capture(self, d: dict, cap: Capture, origin: str, job_id: int | None, used_legacy: bool = False) -> dict:
        drv = self.driver(d["platform"])
        with self.db.tx():
            run = self.store_config(d, "running", cap.running, origin, job_id)
            unsaved = None
            if cap.startup is not None:
                self.store_config(d, "startup", cap.startup, origin, job_id)
                unsaved = int(startup_differs(drv, cap.running, cap.startup, self.filters(d["platform"])))
            now = time.time()
            facts = {k: v for k, v in cap.facts.items() if k in ("hostname", "model", "version", "serial")}
            self.db.update("devices", d["id"], status="ok", last_attempt=now, last_success=now, last_error="",
                           error_kind="", unsaved=unsaved, used_legacy=int(used_legacy), **facts)  # fmt: skip
        run["unsaved"] = unsaved
        run["newly_unsaved"] = unsaved == 1 and d["unsaved"] != 1
        return run

    def prune(self) -> int:
        """Apply retention. Never touches the newest version, a baseline or a pinned version."""
        keep_n, keep_days = int(self.db.setting("keep_versions")), int(self.db.setting("keep_days"))
        where, args = [], []
        if keep_n > 0:
            where.append("rn > ?")
            args.append(keep_n)
        if keep_days > 0:
            where.append("seen_at < ?")
            args.append(time.time() - keep_days * 86400)
        removed = 0
        if where:
            removed = self.db.run(
                "DELETE FROM configs WHERE id IN (SELECT id FROM (SELECT id, seen_at, pinned, ROW_NUMBER() OVER "
                "(PARTITION BY device_id, kind ORDER BY id DESC) rn FROM configs) WHERE rn > 1 AND pinned=0 AND ("
                + " OR ".join(where) + ") AND id NOT IN (SELECT baseline_id FROM devices WHERE baseline_id IS NOT NULL))",
                *args)  # fmt: skip
        self.db.run("DELETE FROM plans WHERE created_at < ?", time.time() - 86400)
        self.db.run("DELETE FROM sessions WHERE expires_at < ?", time.time())
        self.db.run("DELETE FROM deliveries WHERE ts < ?", time.time() - 90 * 86400)
        return removed


_env = jinja2.sandbox.ImmutableSandboxedEnvironment(undefined=jinja2.StrictUndefined, autoescape=False,
                                                    trim_blocks=True, lstrip_blocks=True)  # fmt: skip


def render_template(body: str, variables: dict) -> str:
    """Fill in a push template. An undefined variable is an error, never an empty string."""
    try:
        return _env.from_string(body).render(variables)
    except jinja2.UndefinedError as exc:
        raise ValueError(f"Missing variable: {exc.message}") from None
    except jinja2.TemplateSyntaxError as exc:
        raise ValueError(f"Template error on line {exc.lineno}: {exc.message}") from None
    except (jinja2.TemplateError, TypeError, ValueError, OverflowError, ArithmeticError) as exc:
        raise ValueError(f"Template error: {exc}") from None


def search_pattern(text: str, is_regex: bool, case: bool) -> regex.Pattern:
    return compile_re(text if is_regex else regex.escape(text), 0 if case else regex.IGNORECASE)


__all__ = ["EVENTS", "RE_TIMEOUT", "Core", "render_template", "search_pattern"]
