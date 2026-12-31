"""SQLite storage. One file, no server to install."""

from __future__ import annotations

import contextlib
import json
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any

SCHEMA = """
CREATE TABLE users(
  id INTEGER PRIMARY KEY, username TEXT NOT NULL UNIQUE COLLATE NOCASE, pw_hash TEXT NOT NULL,
  role TEXT NOT NULL CHECK(role IN ('admin','operator','viewer')), disabled INTEGER NOT NULL DEFAULT 0,
  created_at REAL NOT NULL, last_login REAL);
CREATE TABLE sessions(
  token_hash TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  created_at REAL NOT NULL, expires_at REAL NOT NULL, ip TEXT);
CREATE TABLE settings(key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE credentials(
  id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE COLLATE NOCASE, username TEXT NOT NULL,
  password BLOB, enable BLOB, private_key BLOB, key_passphrase BLOB, public_key TEXT NOT NULL DEFAULT '', updated_at REAL NOT NULL);
CREATE TABLE groups(
  id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE COLLATE NOCASE, description TEXT NOT NULL DEFAULT '',
  credential_id INTEGER REFERENCES credentials(id) ON DELETE SET NULL,
  allow_legacy INTEGER NOT NULL DEFAULT 0, allow_telnet INTEGER NOT NULL DEFAULT 0, vars TEXT NOT NULL DEFAULT '{}');
CREATE TABLE devices(
  id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE COLLATE NOCASE, host TEXT NOT NULL, port INTEGER NOT NULL,
  protocol TEXT NOT NULL DEFAULT 'ssh' CHECK(protocol IN ('ssh','telnet')), platform TEXT NOT NULL,
  group_id INTEGER REFERENCES groups(id) ON DELETE SET NULL, site TEXT NOT NULL DEFAULT '',
  credential_id INTEGER REFERENCES credentials(id) ON DELETE SET NULL,
  allow_legacy INTEGER NOT NULL DEFAULT 0, allow_telnet INTEGER NOT NULL DEFAULT 0,
  vars TEXT NOT NULL DEFAULT '{}', notes TEXT NOT NULL DEFAULT '', enabled INTEGER NOT NULL DEFAULT 1,
  created_at REAL NOT NULL, hostname TEXT NOT NULL DEFAULT '', model TEXT NOT NULL DEFAULT '',
  version TEXT NOT NULL DEFAULT '', serial TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'never', last_attempt REAL, last_success REAL, last_error TEXT NOT NULL DEFAULT '',
  error_kind TEXT NOT NULL DEFAULT '', unsaved INTEGER, used_legacy INTEGER NOT NULL DEFAULT 0,
  running_id INTEGER, startup_id INTEGER, baseline_id INTEGER, last_change REAL,
  UNIQUE(host, port));
CREATE INDEX devices_group ON devices(group_id);
CREATE TABLE device_tags(
  device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE, tag TEXT NOT NULL COLLATE NOCASE,
  PRIMARY KEY(device_id, tag)) WITHOUT ROWID;
CREATE TABLE configs(
  id INTEGER PRIMARY KEY, device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  kind TEXT NOT NULL CHECK(kind IN ('running','startup')), created_at REAL NOT NULL, seen_at REAL NOT NULL,
  body BLOB NOT NULL, lines INTEGER NOT NULL, size INTEGER NOT NULL, platform TEXT NOT NULL,
  origin TEXT NOT NULL, cause TEXT NOT NULL, added INTEGER NOT NULL DEFAULT 0, removed INTEGER NOT NULL DEFAULT 0,
  job_id INTEGER, pinned INTEGER NOT NULL DEFAULT 0, note TEXT NOT NULL DEFAULT '');
CREATE INDEX configs_device ON configs(device_id, kind, id);
CREATE INDEX configs_time ON configs(created_at);
CREATE TABLE plans(
  id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL, created_at REAL NOT NULL, type TEXT NOT NULL,
  title TEXT NOT NULL, options TEXT NOT NULL, body BLOB NOT NULL, device_count INTEGER NOT NULL, used INTEGER NOT NULL DEFAULT 0);
CREATE TABLE jobs(
  id INTEGER PRIMARY KEY, type TEXT NOT NULL, title TEXT NOT NULL, status TEXT NOT NULL, created_by TEXT NOT NULL,
  created_at REAL NOT NULL, started_at REAL, finished_at REAL, options TEXT NOT NULL DEFAULT '{}',
  message TEXT NOT NULL DEFAULT '');
CREATE INDEX jobs_status ON jobs(status);
CREATE TABLE job_devices(
  id INTEGER PRIMARY KEY, job_id INTEGER NOT NULL REFERENCES jobs(id) ON DELETE CASCADE,
  device_id INTEGER REFERENCES devices(id) ON DELETE SET NULL, device_name TEXT NOT NULL,
  batch INTEGER NOT NULL DEFAULT 0, status TEXT NOT NULL DEFAULT 'pending', stage TEXT NOT NULL DEFAULT '',
  started_at REAL, finished_at REAL, message TEXT NOT NULL DEFAULT '', error_kind TEXT NOT NULL DEFAULT '',
  payload BLOB, result BLOB, sent INTEGER NOT NULL DEFAULT 0, total INTEGER NOT NULL DEFAULT 0,
  pre_id INTEGER, post_id INTEGER);
CREATE INDEX job_devices_job ON job_devices(job_id, status);
CREATE INDEX job_devices_device ON job_devices(device_id, id);
CREATE TABLE schedules(
  id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE COLLATE NOCASE, cron TEXT NOT NULL, target TEXT NOT NULL,
  enabled INTEGER NOT NULL DEFAULT 1, last_run REAL, next_run REAL, last_job_id INTEGER);
CREATE TABLE templates(
  id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE COLLATE NOCASE, description TEXT NOT NULL DEFAULT '',
  platform TEXT NOT NULL DEFAULT '', mode TEXT NOT NULL DEFAULT 'config', body TEXT NOT NULL, updated_at REAL NOT NULL);
CREATE TABLE rules(
  id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE COLLATE NOCASE, description TEXT NOT NULL DEFAULT '',
  severity TEXT NOT NULL DEFAULT 'medium', platforms TEXT NOT NULL DEFAULT '[]', group_ids TEXT NOT NULL DEFAULT '[]',
  kind TEXT NOT NULL CHECK(kind IN ('must','must_not')), pattern TEXT NOT NULL, is_regex INTEGER NOT NULL DEFAULT 1,
  section TEXT NOT NULL DEFAULT '', fix TEXT NOT NULL DEFAULT '', enabled INTEGER NOT NULL DEFAULT 1,
  controls TEXT NOT NULL DEFAULT '{}');
CREATE TABLE findings(
  rule_id INTEGER NOT NULL REFERENCES rules(id) ON DELETE CASCADE,
  device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE, config_id INTEGER NOT NULL,
  status TEXT NOT NULL, detail TEXT NOT NULL DEFAULT '[]', since REAL NOT NULL, checked_at REAL NOT NULL,
  PRIMARY KEY(rule_id, device_id)) WITHOUT ROWID;
CREATE TABLE channels(
  id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE COLLATE NOCASE, type TEXT NOT NULL CHECK(type IN ('email','webhook')),
  config TEXT NOT NULL, secret BLOB, events TEXT NOT NULL, enabled INTEGER NOT NULL DEFAULT 1);
CREATE TABLE deliveries(
  id INTEGER PRIMARY KEY, ts REAL NOT NULL, channel TEXT NOT NULL, event TEXT NOT NULL, title TEXT NOT NULL,
  status TEXT NOT NULL, error TEXT NOT NULL DEFAULT '');
CREATE TABLE host_keys(
  id INTEGER PRIMARY KEY, host TEXT NOT NULL, port INTEGER NOT NULL, algorithm TEXT NOT NULL, fingerprint TEXT NOT NULL,
  public_key TEXT NOT NULL, first_seen REAL NOT NULL, new_algorithm TEXT, new_fingerprint TEXT, new_key TEXT, new_seen REAL,
  UNIQUE(host, port));
CREATE TABLE filters(
  id INTEGER PRIMARY KEY, platform TEXT NOT NULL DEFAULT '', pattern TEXT NOT NULL, note TEXT NOT NULL DEFAULT '',
  enabled INTEGER NOT NULL DEFAULT 1, UNIQUE(platform, pattern));
CREATE TABLE audit(
  id INTEGER PRIMARY KEY, ts REAL NOT NULL, username TEXT NOT NULL, ip TEXT NOT NULL DEFAULT '', action TEXT NOT NULL,
  target TEXT NOT NULL DEFAULT '', device_id INTEGER, job_id INTEGER, detail TEXT NOT NULL DEFAULT '');
CREATE INDEX audit_ts ON audit(ts);
CREATE INDEX audit_device ON audit(device_id);
CREATE TRIGGER audit_no_update BEFORE UPDATE ON audit BEGIN SELECT RAISE(ABORT, 'the audit log cannot be changed'); END;
CREATE TRIGGER audit_no_delete BEFORE DELETE ON audit BEGIN SELECT RAISE(ABORT, 'the audit log cannot be changed'); END;
CREATE TABLE terminals(
  id INTEGER PRIMARY KEY, username TEXT NOT NULL, device_id INTEGER, device_name TEXT NOT NULL,
  started_at REAL NOT NULL, ended_at REAL, log BLOB);
"""

VERSION = 3
# What each version added. A new database gets it all from SCHEMA.
UPGRADES = {2: ["ALTER TABLE credentials ADD COLUMN public_key TEXT NOT NULL DEFAULT ''"],
            3: ["ALTER TABLE rules ADD COLUMN controls TEXT NOT NULL DEFAULT '{}'"]}  # fmt: skip

DEFAULTS: dict[str, Any] = {
    "concurrency": 40, "device_timeout": 600, "silence_timeout": 30, "connect_timeout": 15, "keep_versions": 200,
    "keep_days": 0, "stale_hours": 26, "old_days": 7, "revert_minutes": 5, "default_credential_id": None, "syslog_enabled": False, "syslog_port": 5514,
    "syslog_bind": "127.0.0.1", "syslog_delay": 10, "log_terminals": False, "session_hours": 12, "base_url": "",
    "brand_name": "", "brand_message": "", "brand_plate": False, "update_check": True,
}  # fmt: skip


class Database:
    def __init__(self, path: Path):
        self.path = path
        self._local = threading.local()
        self._write = threading.RLock()
        self._all: list[sqlite3.Connection] = []
        self._closed = False
        path.parent.mkdir(parents=True, exist_ok=True)
        with self.tx() as c:
            found = c.execute("PRAGMA user_version").fetchone()[0]
            if found == 0:
                for stmt in _statements(SCHEMA):
                    c.execute(stmt)
                c.execute(f"PRAGMA user_version={VERSION}")
            elif found < VERSION:
                for v in range(found + 1, VERSION + 1):
                    for stmt in UPGRADES[v]:
                        c.execute(stmt)
                c.execute(f"PRAGMA user_version={VERSION}")
            elif found > VERSION:
                raise RuntimeError(f"{path} was written by a newer Patina (schema {found}). Update Patina to open it.")

    @property
    def conn(self) -> sqlite3.Connection:
        c = getattr(self._local, "conn", None)
        if c is None:
            c = sqlite3.connect(self.path, timeout=30, check_same_thread=False, isolation_level=None)
            c.row_factory = sqlite3.Row
            c.execute("PRAGMA journal_mode=WAL")
            c.execute("PRAGMA synchronous=NORMAL")
            c.execute("PRAGMA foreign_keys=ON")
            self._local.conn = c
            self._all.append(c)
        return c

    @contextlib.contextmanager
    def tx(self):
        """A write transaction. Nested use joins the outer one."""
        with self._write:
            c = self.conn
            if c.in_transaction:
                yield c
                return
            c.execute("BEGIN IMMEDIATE")
            try:
                yield c
            except BaseException:
                c.execute("ROLLBACK")
                raise
            c.execute("COMMIT")

    def all(self, sql: str, *args: Any) -> list[dict]:
        return [dict(r) for r in self.conn.execute(sql, args)]

    def one(self, sql: str, *args: Any) -> dict | None:
        r = self.conn.execute(sql, args).fetchone()
        return dict(r) if r else None

    def val(self, sql: str, *args: Any) -> Any:
        r = self.conn.execute(sql, args).fetchone()
        return r[0] if r else None

    def run(self, sql: str, *args: Any) -> int:
        """Execute one write. Returns the new row id for an INSERT, otherwise the number of rows."""
        with self.tx() as c:
            cur = c.execute(sql, args)
            return cur.lastrowid if sql.lstrip()[:6].upper() == "INSERT" else cur.rowcount

    def insert(self, table: str, **values: Any) -> int:
        cols = ",".join(values)
        return self.run(f"INSERT INTO {table}({cols}) VALUES({','.join('?' * len(values))})", *values.values())

    def update(self, table: str, id_: int, **values: Any) -> int:
        sets = ",".join(f"{k}=?" for k in values)
        return self.run(f"UPDATE {table} SET {sets} WHERE id=?", *values.values(), id_)

    # -- settings ---------------------------------------------------------------------------

    def setting(self, key: str) -> Any:
        raw = self.val("SELECT value FROM settings WHERE key=?", key)
        return json.loads(raw) if raw is not None else DEFAULTS.get(key)

    def settings(self) -> dict[str, Any]:
        saved = {r["key"]: json.loads(r["value"]) for r in self.all("SELECT key, value FROM settings")}
        return {k: saved.get(k, v) for k, v in DEFAULTS.items()}

    def set_setting(self, key: str, value: Any) -> None:
        self.run("INSERT INTO settings(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                 key, json.dumps(value))  # fmt: skip

    def audit(self, username: str, action: str, target: str = "", *, ip: str = "", device_id: int | None = None,
              job_id: int | None = None, detail: Any = "") -> None:  # fmt: skip
        self.insert("audit", ts=time.time(), username=username, ip=ip, action=action, target=target, device_id=device_id,
                    job_id=job_id, detail=detail if isinstance(detail, str) else json.dumps(detail))  # fmt: skip

    def close(self) -> None:
        for c in self._all:
            with contextlib.suppress(sqlite3.Error):
                c.close()
        self._all.clear()


def _statements(script: str) -> list[str]:
    out, buf = [], ""
    for line in script.splitlines():
        buf += line + "\n"
        if sqlite3.complete_statement(buf):
            out.append(buf)
            buf = ""
    return out
