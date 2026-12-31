"""HTTP API. Every response that contains config text is masked unless an operator asks to reveal it."""

from __future__ import annotations

import csv
import io
import ipaddress
import json
import re
import sqlite3
import time
from typing import Annotated, Any, Literal

import asyncssh
from fastapi import APIRouter, Body, Depends, HTTPException, Query, Request, Response, WebSocket, WebSocketDisconnect
from fastapi.responses import PlainTextResponse
from pydantic import BaseModel, Field, field_validator

from . import (
    __version__,
    brand,
    compliance,
    cron,
    diffing,
    discovery,
    frameworks,
    ops,
    restore,
    terminal,
    textproc,
    vault,
)
from .core import EVENTS, Core, render_template, search_pattern
from .db import DEFAULTS
from .driver import RE_TIMEOUT, DriverError, compile_re
from .errors import PatinaError

router = APIRouter(prefix="/api")
COOKIE = "patina_session"
LEVEL = {"viewer": 0, "operator": 1, "admin": 2}


def core_of(request: Request) -> Core:
    return request.app.state.core


def client_ip(request: Request | WebSocket) -> str:
    return request.client.host if request.client else ""


def find_user(core: Core, token: str | None) -> dict | None:
    if not token:
        return None
    th = vault.token_hash(token)
    u = core.db.one("SELECT u.id, u.username, u.role, u.disabled, s.expires_at FROM sessions s JOIN users u ON u.id=s.user_id "
                    "WHERE s.token_hash=?", th)  # fmt: skip
    if not u or u["disabled"] or u["expires_at"] < time.time():
        return None
    return {**u, "token_hash": th}


def need(role: str):
    def check(request: Request) -> dict:
        user = find_user(core_of(request), request.cookies.get(COOKIE))
        if not user:
            raise HTTPException(401, "Sign in to continue.")
        if LEVEL[user["role"]] < LEVEL[role]:
            raise HTTPException(403, f"This needs the {role} role. You are signed in as {user['role']}.")
        user["ip"] = client_ip(request)
        return user

    return check


C = Annotated[Core, Depends(core_of)]
Viewer = Annotated[dict, Depends(need("viewer"))]
Operator = Annotated[dict, Depends(need("operator"))]
Admin = Annotated[dict, Depends(need("admin"))]

Name = Annotated[str, Field(min_length=1, max_length=120, pattern=r"^[^\x00-\x1f<>]+$")]


def not_found(what: str) -> HTTPException:
    return HTTPException(404, f"{what} not found.")


def unique(exc: sqlite3.IntegrityError, what: str) -> HTTPException:
    if "host" in str(exc):
        return HTTPException(409, "Another device already uses this address and port.")
    return HTTPException(409, f"{what} with this name already exists.")


# -- sign-in -----------------------------------------------------------------------------------


class Login(BaseModel):
    username: str = Field(max_length=120)
    password: str = Field(max_length=1000)


class Setup(BaseModel):
    username: Name
    password: str = Field(min_length=12, max_length=1000)
    setup_code: str = ""


class Throttle:
    """Slows password guessing. Counts failures per address and per username."""

    def __init__(self):
        self.fails: dict[str, list[float]] = {}

    def check(self, *keys: str) -> None:
        now = time.time()
        for k in keys:
            recent = [t for t in self.fails.get(k, []) if now - t < 300]
            self.fails[k] = recent
            if len(recent) >= 10:
                raise HTTPException(429, "Too many failed sign-ins. Wait 5 minutes and try again.")

    def fail(self, *keys: str) -> None:
        if len(self.fails) > 10000:
            self.fails.clear()
        for k in keys:
            self.fails.setdefault(k, []).append(time.time())

    def clear(self, *keys: str) -> None:
        for k in keys:
            self.fails.pop(k, None)


def start_session(core: Core, request: Request, response: Response, user_id: int) -> None:
    import secrets

    token = secrets.token_urlsafe(32)
    hours = float(core.db.setting("session_hours"))
    core.db.insert("sessions", token_hash=vault.token_hash(token), user_id=user_id, created_at=time.time(),
                   expires_at=time.time() + hours * 3600, ip=client_ip(request))  # fmt: skip
    core.db.update("users", user_id, last_login=time.time())
    response.set_cookie(COOKIE, token, max_age=int(hours * 3600), httponly=True, samesite="strict",
                        secure=request.url.scheme == "https", path="/")  # fmt: skip


@router.get("/state")
def state(request: Request, core: C):
    user = find_user(core, request.cookies.get(COOKIE))
    first = core.db.val("SELECT COUNT(*) FROM users") == 0
    out: dict[str, Any] = {"version": __version__, "setup": first, "demo": core.demo,
                           "needs_code": first and bool(request.app.state.setup_code), "user": None, "brand": brand.public(core.db)}  # fmt: skip
    if user:
        out["user"] = {k: user[k] for k in ("id", "username", "role")}
        out["platforms"] = [d.public() for d in sorted(core.registry.drivers.values(), key=lambda d: d.label)]
        out["events"] = EVENTS
        out["revert_minutes"] = core.db.setting("revert_minutes")
        if user["role"] == "admin" and (new := request.app.state.updates.available()):
            out["update"] = new["version"]
        if core.demo:
            out["real_devices"] = sum(1 for d in core.db.all("SELECT host FROM devices") if not simulated(d["host"]))
    return out


def simulated(host: str) -> bool:
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return host.lower() == "localhost"


@router.post("/setup")
def setup(body: Setup, request: Request, response: Response, core: C):
    code = request.app.state.setup_code
    if code and body.setup_code.strip() != code:
        raise HTTPException(403, "The setup code is wrong. It is printed in the window where Patina was started.")
    hashed = vault.hash_password(body.password)
    with core.db.tx():
        if core.db.val("SELECT COUNT(*) FROM users"):
            raise HTTPException(409, "Patina is already set up. Sign in instead.")
        uid = core.db.insert("users", username=body.username, pw_hash=hashed, role="admin", created_at=time.time())
    core.db.audit(body.username, "user.first_admin", body.username, ip=client_ip(request))
    start_session(core, request, response, uid)
    return {"ok": True}


@router.post("/login")
def login(body: Login, request: Request, response: Response, core: C):
    throttle: Throttle = request.app.state.throttle
    ip = client_ip(request)
    keys = (f"ip:{ip}", f"user:{body.username.lower()}")
    throttle.check(*keys)
    u = core.db.one("SELECT * FROM users WHERE username=?", body.username)
    ok = vault.verify_password(body.password, u["pw_hash"] if u else vault.DUMMY_HASH)
    if not u or not ok or u["disabled"]:
        throttle.fail(*keys)
        core.db.audit(body.username[:120], "login.failed", ip=ip)
        raise HTTPException(401, "The username or password is wrong.")
    throttle.clear(*keys)
    start_session(core, request, response, u["id"])
    core.db.audit(u["username"], "login", ip=ip)
    return {"ok": True}


@router.post("/logout")
def logout(request: Request, response: Response, core: C):
    token = request.cookies.get(COOKIE)
    if token:
        core.db.run("DELETE FROM sessions WHERE token_hash=?", vault.token_hash(token))
    response.delete_cookie(COOKIE, path="/")
    return {"ok": True}


class NewPassword(BaseModel):
    current: str = Field(max_length=1000)
    new: str = Field(min_length=12, max_length=1000)


@router.post("/password")
def change_password(body: NewPassword, user: Viewer, core: C, request: Request):
    throttle: Throttle = request.app.state.throttle
    throttle.check(f"pw:{user['id']}")
    if not vault.verify_password(body.current, core.db.val("SELECT pw_hash FROM users WHERE id=?", user["id"])):
        throttle.fail(f"pw:{user['id']}")
        raise HTTPException(400, "The current password is wrong.")
    core.db.update("users", user["id"], pw_hash=vault.hash_password(body.new))
    core.db.run("DELETE FROM sessions WHERE user_id=? AND token_hash<>?", user["id"], user["token_hash"])
    core.db.audit(user["username"], "user.password", user["username"], ip=user["ip"])
    return {"ok": True}


class UserIn(BaseModel):
    username: Name
    role: Literal["admin", "operator", "viewer"]
    disabled: bool = False
    password: str | None = Field(None, min_length=12, max_length=1000)


@router.get("/users")
def users(user: Admin, core: C):
    return core.db.all("SELECT id, username, role, disabled, created_at, last_login FROM users ORDER BY username")


@router.post("/users")
def user_add(body: UserIn, user: Admin, core: C):
    if not body.password:
        raise HTTPException(422, "Set a password of at least 12 characters.")
    try:
        uid = core.db.insert("users", username=body.username, role=body.role, disabled=int(body.disabled),
                             pw_hash=vault.hash_password(body.password), created_at=time.time())  # fmt: skip
    except sqlite3.IntegrityError as exc:
        raise unique(exc, "A user") from None
    core.db.audit(user["username"], "user.add", body.username, ip=user["ip"], detail={"role": body.role})
    return {"id": uid}


@router.put("/users/{uid}")
def user_edit(uid: int, body: UserIn, user: Admin, core: C):
    with core.db.tx():
        old = core.db.one("SELECT * FROM users WHERE id=?", uid)
        if not old:
            raise not_found("User")
        others = core.db.val("SELECT COUNT(*) FROM users WHERE role='admin' AND disabled=0 AND id<>?", uid)
        if not others and (body.role != "admin" or body.disabled):
            raise HTTPException(409, "This is the last active admin, so it must stay an active admin.")
        try:
            core.db.update("users", uid, username=body.username, role=body.role, disabled=int(body.disabled))
        except sqlite3.IntegrityError as exc:
            raise unique(exc, "A user") from None
        if body.password:
            core.db.update("users", uid, pw_hash=vault.hash_password(body.password))
        if body.password or body.disabled or body.role != old["role"]:
            core.db.run("DELETE FROM sessions WHERE user_id=? AND token_hash<>?", uid, user["token_hash"])
    core.db.audit(user["username"], "user.edit", body.username, ip=user["ip"],
                  detail={"role": body.role, "disabled": body.disabled, "password_reset": bool(body.password)})  # fmt: skip
    return {"ok": True}


@router.delete("/users/{uid}")
def user_delete(uid: int, user: Admin, core: C):
    old = core.db.one("SELECT * FROM users WHERE id=?", uid)
    if not old:
        raise not_found("User")
    if uid == user["id"]:
        raise HTTPException(409, "You cannot delete your own account.")
    core.db.run("DELETE FROM users WHERE id=?", uid)
    core.db.audit(user["username"], "user.delete", old["username"], ip=user["ip"])
    return {"ok": True}


# -- overview ----------------------------------------------------------------------------------


@router.get("/overview")
def overview(user: Viewer, core: C):
    db, now = core.db, time.time()
    stale = now - float(db.setting("stale_hours")) * 3600
    counts = db.one("""SELECT COUNT(*) total, COALESCE(SUM(enabled=0),0) disabled,
        COALESCE(SUM(enabled AND status='ok' AND last_success>=?1),0) current,
        COALESCE(SUM(enabled AND status='failed'),0) failing,
        COALESCE(SUM(enabled AND status='ok' AND last_success<?1),0) stale,
        COALESCE(SUM(enabled AND status='never'),0) never,
        COALESCE(SUM(enabled AND unsaved=1),0) unsaved,
        COALESCE(SUM(enabled AND baseline_id IS NOT NULL),0) baselined FROM devices""", stale)  # fmt: skip
    changes = db.all("""SELECT c.id, c.device_id, d.name, c.created_at, c.cause, c.origin, c.added, c.removed, c.job_id,
        (SELECT MAX(p.id) FROM configs p WHERE p.device_id=c.device_id AND p.kind='running' AND p.id<c.id) previous_id
        FROM configs c JOIN devices d ON d.id=c.device_id
        WHERE c.kind='running' AND c.cause<>'first' AND c.created_at>? ORDER BY c.id DESC LIMIT 60""", now - 7 * 86400)  # fmt: skip
    failing = db.all("""SELECT id, name, host, platform, last_error, error_kind, last_success, last_attempt FROM devices
        WHERE enabled=1 AND status='failed' ORDER BY error_kind='host_key' DESC, last_attempt DESC LIMIT 60""")
    overdue = db.all("""SELECT id, name, host, platform, last_success FROM devices WHERE enabled=1 AND status IN ('ok','never')
        AND (last_success IS NULL OR last_success<?) ORDER BY last_success LIMIT 60""", stale)
    unsaved = db.all("SELECT id, name, host, platform, last_success FROM devices WHERE enabled=1 AND unsaved=1 ORDER BY name LIMIT 60")
    fleet = [[r["id"], r["name"], "stale" if r["status"] == "ok" and r["last_success"] < stale else r["status"], r["last_success"]] for r in
             db.all("SELECT id, name, status, last_success FROM devices WHERE enabled=1 ORDER BY name COLLATE NOCASE LIMIT 5000")]  # fmt: skip
    comp = db.one("SELECT COALESCE(SUM(status='fail'),0) fail, COALESCE(SUM(status='pass'),0) pass FROM findings")
    checks = db.one("""SELECT COUNT(*) checked, COALESCE(SUM(bad),0) failing FROM (SELECT MAX(f.status IN ('fail','error')) bad
        FROM findings f JOIN devices d ON d.id=f.device_id WHERE d.enabled=1 GROUP BY f.device_id)""")
    broken = checks["failing"]
    trouble = db.val("""SELECT COUNT(*) FROM devices d WHERE d.enabled=1 AND (d.status='failed' OR EXISTS(
        SELECT 1 FROM findings f WHERE f.device_id=d.id AND f.status IN ('fail','error')))""")
    old = now - db.setting("old_days") * 86400
    ages = db.one("""SELECT COALESCE(SUM(last_success>=?1),0) fresh, COALESCE(SUM(last_success<?1 AND last_success>=?2),0) aging,
        COALESCE(SUM(last_success<?2),0) old, COALESCE(SUM(last_success IS NULL),0) none FROM devices WHERE enabled=1""", stale, old)
    today = db.one("""SELECT COUNT(*) changes, COUNT(DISTINCT device_id) devices, COUNT(DISTINCT CASE WHEN cause='external' THEN device_id END) outside
        FROM configs WHERE kind='running' AND cause<>'first' AND created_at>?""", now - 86400)
    jobs = db.all("SELECT id, title, type, status, created_at FROM jobs WHERE status IN ('running','queued','paused') ORDER BY id DESC LIMIT 5")
    nxt = db.one("SELECT name, next_run FROM schedules WHERE enabled=1 AND next_run IS NOT NULL ORDER BY next_run LIMIT 1")
    return {"counts": counts, "changes": changes, "failing": failing, "overdue": overdue, "unsaved": unsaved, "fleet": fleet,
            "compliance": {**(comp or {}), "devices_failing": broken}, "active_jobs": jobs, "next_schedule": nxt,
            "stale_hours": db.setting("stale_hours"), "old_days": db.setting("old_days"), "ages": ages, "today": today, "trouble": trouble, "checks": checks,
            "host_key_alerts": db.val("SELECT COUNT(*) FROM host_keys WHERE new_fingerprint IS NOT NULL")}  # fmt: skip


@router.get("/changes")
def changes(user: Viewer, core: C, hours: Annotated[int, Query(ge=1, le=8760)] = 24, offset: Annotated[int, Query(ge=0)] = 0):
    """Config changes on every device, newest first."""
    where = "FROM configs c JOIN devices d ON d.id=c.device_id WHERE c.kind='running' AND c.cause<>'first' AND c.created_at>?"
    since = time.time() - hours * 3600
    items = core.db.all(f"""SELECT c.id, c.device_id, d.name, d.site, c.created_at, c.cause, c.origin, c.added, c.removed, c.job_id, j.created_by,
        (SELECT MAX(p.id) FROM configs p WHERE p.device_id=c.device_id AND p.kind='running' AND p.id<c.id) previous_id
        {where.replace(" WHERE", " LEFT JOIN jobs j ON j.id=c.job_id WHERE")} ORDER BY c.id DESC LIMIT 100 OFFSET ?""", since, offset)  # fmt: skip
    return {"items": items, "total": core.db.val("SELECT COUNT(*) " + where, since)}


# -- devices -----------------------------------------------------------------------------------


class DeviceIn(BaseModel):
    name: Name
    host: str = Field(min_length=1, max_length=253, pattern=r"^[A-Za-z0-9.:_\-]+$")
    port: int = Field(22, ge=1, le=65535)
    protocol: Literal["ssh", "telnet"] = "ssh"
    platform: str
    group_id: int | None = None
    site: str = Field("", max_length=120)
    credential_id: int | None = None
    allow_legacy: bool = False
    allow_telnet: bool = False
    vars: dict[str, Any] = {}
    notes: str = Field("", max_length=5000)
    enabled: bool = True
    tags: list[str] = []

    @field_validator("tags")
    @classmethod
    def _tags(cls, v):
        out = sorted({t.strip() for t in v if t.strip()}, key=str.lower)
        if any(len(t) > 60 or re.search(r"[,\x00-\x1f]", t) for t in out):
            raise ValueError("A tag may have up to 60 characters and no commas")
        return out

    @field_validator("vars")
    @classmethod
    def _vars(cls, v):
        for k in v:
            if not re.fullmatch(r"[A-Za-z_]\w*", k):
                raise ValueError(f'"{k}" is not a valid variable name. Use letters, digits and _.')
        return v


SORTS = {"name": "d.name COLLATE NOCASE", "host": "d.host", "platform": "d.platform", "group": "g.name COLLATE NOCASE",
         "site": "d.site COLLATE NOCASE", "status": "d.status", "last_success": "d.last_success", "version": "d.version",
         "model": "d.model", "last_change": "d.last_change"}  # fmt: skip


def device_filter(core: Core, q="", group_id=None, site=None, tag=None, platform=None, status=None) -> tuple[str, list]:
    where, args = ["1=1"], []
    for word in q.split():
        like = "%" + word.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
        cols = ("d.name", "d.host", "d.hostname", "d.site", "d.model", "d.version", "d.serial", "d.platform", "g.name", "d.notes")
        where.append("(" + " OR ".join(f"{c} LIKE ? ESCAPE '\\'" for c in cols)
                     + " OR EXISTS(SELECT 1 FROM device_tags t WHERE t.device_id=d.id AND t.tag LIKE ? ESCAPE '\\'))")  # fmt: skip
        args += [like] * (len(cols) + 1)
    for col, value in (("d.group_id", group_id), ("d.site", site), ("d.platform", platform)):
        if value not in (None, ""):
            where.append(f"{col}=?")
            args.append(value)
    if tag:
        where.append("EXISTS(SELECT 1 FROM device_tags t WHERE t.device_id=d.id AND t.tag=?)")
        args.append(tag)
    stale = time.time() - float(core.db.setting("stale_hours")) * 3600
    special = {
        "failed": "d.enabled=1 AND d.status='failed'", "never": "d.enabled=1 AND d.status='never'",
        "disabled": "d.enabled=0", "unsaved": "d.enabled=1 AND d.unsaved=1",
        "legacy": "d.enabled=1 AND (d.used_legacy=1 OR d.protocol='telnet' OR d.allow_legacy=1)",
        "noncompliant": "EXISTS(SELECT 1 FROM findings f WHERE f.device_id=d.id AND f.status='fail')",
    }  # fmt: skip
    old = time.time() - core.db.setting("old_days") * 86400
    if status in ("fresh", "aging", "old", "none"):  # By the age of the last good backup, whatever happened since.
        where.append("d.enabled=1 AND " + {"fresh": "d.last_success>=?", "aging": "d.last_success<? AND d.last_success>=?", "old": "d.last_success<?",
                                           "none": "d.last_success IS NULL"}[status])  # fmt: skip
        args += {"fresh": [stale], "aging": [stale, old], "old": [old], "none": []}[status]
    elif status == "trouble":
        where.append("d.enabled=1 AND (d.status='failed' OR EXISTS(SELECT 1 FROM findings f WHERE f.device_id=d.id AND f.status IN ('fail','error')))")
    elif status == "current":
        where.append("d.enabled=1 AND d.status='ok' AND d.last_success>=?")
        args.append(stale)
    elif status == "stale":
        where.append("d.enabled=1 AND d.status='ok' AND d.last_success<?")
        args.append(stale)
    elif status in special:
        where.append(special[status])
    return " AND ".join(where), args


FilterQ = Annotated[str, Query(max_length=200)]


@router.get("/devices")
def devices(user: Viewer, core: C, q: FilterQ = "", group_id: int | None = None, site: str | None = None, tag: str | None = None,
            platform: str | None = None, status: str | None = None, sort: str = "name", desc: bool = False,
            limit: Annotated[int, Query(ge=1, le=500)] = 100, offset: Annotated[int, Query(ge=0)] = 0):  # fmt: skip
    where, args = device_filter(core, q, group_id, site, tag, platform, status)
    base = f"FROM devices d LEFT JOIN groups g ON g.id=d.group_id WHERE {where}"
    order = SORTS.get(sort, SORTS["name"]) + (" DESC" if desc else "")
    rows = core.db.all(
        "SELECT d.id, d.name, d.host, d.port, d.protocol, d.platform, d.group_id, g.name group_name, d.site, d.enabled, "
        "d.status, d.last_success, d.last_attempt, d.last_error, d.error_kind, d.unsaved, d.used_legacy, d.model, d.version, "
        "d.hostname, d.last_change, d.running_id, d.baseline_id, "
        "(SELECT GROUP_CONCAT(tag, ',') FROM device_tags t WHERE t.device_id=d.id) tags, "
        "(SELECT COUNT(*) FROM findings f WHERE f.device_id=d.id AND f.status='fail') violations "
        f"{base} ORDER BY {order}, d.name LIMIT ? OFFSET ?", *args, limit, offset)  # fmt: skip
    for r in rows:
        r["tags"] = r["tags"].split(",") if r["tags"] else []
    return {"total": core.db.val(f"SELECT COUNT(*) {base}", *args), "items": rows}


@router.get("/devices/ids")
def device_ids(user: Viewer, core: C, q: FilterQ = "", group_id: int | None = None, site: str | None = None,
               tag: str | None = None, platform: str | None = None, status: str | None = None):  # fmt: skip
    where, args = device_filter(core, q, group_id, site, tag, platform, status)
    return [r["id"] for r in core.db.all(f"SELECT d.id FROM devices d LEFT JOIN groups g ON g.id=d.group_id WHERE {where}", *args)]


@router.get("/facets")
def facets(user: Viewer, core: C):
    db = core.db
    return {"groups": db.all("SELECT g.id, g.name, COUNT(d.id) n FROM groups g LEFT JOIN devices d ON d.group_id=g.id GROUP BY g.id ORDER BY g.name"),
            "sites": db.all("SELECT site name, COUNT(*) n FROM devices WHERE site<>'' GROUP BY site ORDER BY site"),
            "tags": db.all("SELECT tag name, COUNT(*) n FROM device_tags GROUP BY tag ORDER BY tag"),
            "platforms": db.all("SELECT platform name, COUNT(*) n FROM devices GROUP BY platform ORDER BY platform"),
            "total": db.val("SELECT COUNT(*) FROM devices WHERE enabled=1")}  # fmt: skip


def check_refs(core: Core, group_id: int | None, credential_id: int | None, platform: str | None = None) -> None:
    if platform is not None and platform not in core.registry.drivers:
        raise HTTPException(422, f"Unknown platform '{platform}'.")
    if group_id and not core.db.val("SELECT 1 FROM groups WHERE id=?", group_id):
        raise HTTPException(422, "That group does not exist.")
    if credential_id and not core.db.val("SELECT 1 FROM credentials WHERE id=?", credential_id):
        raise HTTPException(422, "That credential does not exist.")


def save_device(core: Core, body: DeviceIn, did: int | None = None) -> int:
    check_refs(core, body.group_id, body.credential_id, body.platform)
    fields = body.model_dump(exclude={"tags", "vars"})
    fields.update(vars=json.dumps(body.vars), allow_legacy=int(body.allow_legacy), allow_telnet=int(body.allow_telnet),
                  enabled=int(body.enabled))  # fmt: skip
    with core.db.tx():
        if did is None:
            did = core.db.insert("devices", **fields, created_at=time.time())
        elif not core.db.update("devices", did, **fields):
            raise not_found("Device")
        core.db.run("DELETE FROM device_tags WHERE device_id=?", did)
        for t in body.tags:
            core.db.insert("device_tags", device_id=did, tag=t)
    return did


@router.post("/devices")
def device_add(body: DeviceIn, user: Admin, core: C):
    try:
        did = save_device(core, body)
    except sqlite3.IntegrityError as exc:
        raise unique(exc, "A device") from None
    core.db.audit(user["username"], "device.add", body.name, ip=user["ip"], device_id=did, detail={"address": f"{body.host}:{body.port}"})
    return {"id": did}


@router.get("/devices/{did}")
def device_get(did: int, user: Viewer, core: C):
    d = core.db.one("SELECT d.*, g.name group_name, g.allow_legacy group_legacy, g.allow_telnet group_telnet, g.vars group_vars "
                    "FROM devices d LEFT JOIN groups g ON g.id=d.group_id WHERE d.id=?", did)  # fmt: skip
    if not d:
        raise not_found("Device")
    d["vars"] = json.loads(d["vars"])
    d["group_vars"] = json.loads(d["group_vars"] or "{}")
    d["tags"] = [r["tag"] for r in core.db.all("SELECT tag FROM device_tags WHERE device_id=? ORDER BY tag", did)]
    d["findings"] = findings_of(core, "WHERE f.device_id=?", did)
    d["host_key"] = core.db.one("SELECT id, algorithm, fingerprint, first_seen, new_fingerprint, new_seen FROM host_keys WHERE host=? AND port=?",
                                d["host"], d["port"])  # fmt: skip
    try:
        c = core.credential(d)
        d["credential_used"] = {"name": c["name"], "username": c["username"]}
    except PatinaError:
        d["credential_used"] = None
    if d["running_id"]:
        d["safety"] = ops.safety_status(core.driver(d["platform"]), core.raw(d["running_id"])) if d["platform"] in core.registry.drivers else None
    if user["role"] == "viewer":
        d["vars"] = d["group_vars"] = {}
    return d


@router.put("/devices/{did}")
def device_edit(did: int, body: DeviceIn, user: Admin, core: C):
    old = core.db.one("SELECT * FROM devices WHERE id=?", did)
    if not old:
        raise not_found("Device")
    try:
        save_device(core, body, did)
    except sqlite3.IntegrityError as exc:
        raise unique(exc, "A device") from None
    new = core.db.one("SELECT * FROM devices WHERE id=?", did)
    assert new
    changed = {k: [old[k], new[k]] for k in ("name", "host", "port", "protocol", "platform", "group_id", "site", "credential_id",
                                             "allow_legacy", "allow_telnet", "enabled") if old[k] != new[k]}  # fmt: skip
    core.db.audit(user["username"], "device.edit", body.name, ip=user["ip"], device_id=did, detail=changed)
    if old["platform"] != new["platform"] or old["group_id"] != new["group_id"]:
        compliance.check_device(core, did)
    return {"ok": True}


class Bulk(BaseModel):
    ids: list[int] = Field(min_length=1, max_length=20000)
    action: Literal["group", "site", "add_tag", "remove_tag", "enable", "disable", "delete", "credential", "allow_legacy", "allow_telnet"]
    value: str | int | bool | None = None


@router.post("/devices/bulk")
def device_bulk(body: Bulk, user: Admin, core: C):
    db, v = core.db, body.value
    ref: int | None = None
    if body.action in ("group", "credential"):
        if v and not str(v).isdigit():
            raise HTTPException(422, f"Choose a {body.action} from the list.")
        ref = int(v) if v else None
        check_refs(core, ref if body.action == "group" else None, ref if body.action == "credential" else None)
    column = {"group": ("group_id", ref), "credential": ("credential_id", ref), "site": ("site", str(v or "").strip()),
              "enable": ("enabled", 1), "disable": ("enabled", 0), "allow_legacy": ("allow_legacy", int(bool(v))),
              "allow_telnet": ("allow_telnet", int(bool(v)))}  # fmt: skip
    if body.action in ("add_tag", "remove_tag") and (not str(v or "").strip() or "," in str(v) or len(str(v)) > 60):
        raise HTTPException(422, "Enter one tag without commas.")
    if body.action == "site" and len(str(v or "")) > 120:
        raise HTTPException(422, "The site name is too long.")
    n = 0
    with db.tx():
        for i in body.ids:
            if body.action == "delete":
                n += db.run("DELETE FROM devices WHERE id=?", i)
            elif body.action == "add_tag":
                if db.val("SELECT 1 FROM devices WHERE id=?", i):
                    db.run("INSERT OR IGNORE INTO device_tags(device_id, tag) VALUES(?,?)", i, str(v).strip())
                    n += 1
            elif body.action == "remove_tag":
                n += db.run("DELETE FROM device_tags WHERE device_id=? AND tag=?", i, str(v).strip())
            else:
                col, val = column[body.action]
                n += db.update("devices", i, **{col: val})
        db.audit(user["username"], f"device.bulk_{body.action}", f"{n} devices", ip=user["ip"], detail={"value": v, "ids": body.ids[:500]})
    return {"changed": n}


CSV_COLS = ["name", "host", "port", "protocol", "platform", "group", "site", "tags", "credential", "allow_legacy", "allow_telnet",
            "enabled", "notes"]  # fmt: skip


def cell(value: Any) -> str:
    """A spreadsheet runs cells that start with these characters as formulas."""
    s = str(value if value is not None else "")
    return "'" + s if s[:1] in "=+-@\t\r" and s else s


def to_csv(header: list[str], rows: list[list], filename: str) -> Response:
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\r\n")
    w.writerow(header)
    w.writerows([[cell(c) for c in r] for r in rows])
    return Response("\ufeff" + buf.getvalue(), media_type="text/csv; charset=utf-8",
                    headers={"Content-Disposition": f'attachment; filename="{filename}"'})  # fmt: skip


@router.get("/export/devices.csv")
def device_export(user: Operator, core: C):
    rows = core.db.all("""SELECT d.*, g.name group_name, c.name cred_name,
        (SELECT GROUP_CONCAT(tag, ';') FROM device_tags t WHERE t.device_id=d.id) tag_list
        FROM devices d LEFT JOIN groups g ON g.id=d.group_id LEFT JOIN credentials c ON c.id=d.credential_id ORDER BY d.name""")
    names = sorted({k for r in rows for k in json.loads(r["vars"])})
    data = [[r["name"], r["host"], r["port"], r["protocol"], r["platform"], r["group_name"], r["site"], r["tag_list"], r["cred_name"],
             "yes" if r["allow_legacy"] else "", "yes" if r["allow_telnet"] else "", "yes" if r["enabled"] else "no", r["notes"],
             *[json.loads(r["vars"]).get(n, "") for n in names]] for r in rows]  # fmt: skip
    core.db.audit(user["username"], "device.export", f"{len(rows)} devices", ip=user["ip"])
    return to_csv([*CSV_COLS, *[f"var:{n}" for n in names]], data, "patina-devices.csv")


class ImportIn(BaseModel):
    text: str = Field(max_length=20_000_000)
    commit: bool = False


@router.post("/devices/import")
def device_import(body: ImportIn, user: Admin, core: C):
    """Check a CSV file, and write it only when `commit` is set and every row is valid."""
    db = core.db
    text = body.text.lstrip("\ufeff")
    # The header row decides the separator. Data rows cannot, because tags may be separated by ; themselves.
    header = text.lstrip().split("\n", 1)[0]
    reader = csv.DictReader(io.StringIO(text.lstrip()), delimiter=max(",;\t", key=header.count))
    fields = [(f or "").strip().lower() for f in reader.fieldnames or []]
    missing = [c for c in ("name", "host", "platform") if c not in fields]
    if missing:
        raise HTTPException(422, f"The file has no column named {', '.join(missing)}. The first row must hold column names.")
    unknown = [f for f in fields if f and f not in CSV_COLS and not f.startswith("var:")]
    creds = {r["name"].lower(): r["id"] for r in db.all("SELECT id, name FROM credentials")}
    groups = {r["name"].lower(): r["id"] for r in db.all("SELECT id, name FROM groups")}
    known = {r["name"].lower(): r for r in db.all("SELECT * FROM devices")}
    addr = {(r["host"], r["port"]): r["name"].lower() for r in known.values()}
    rows, seen, new_groups = [], set(), {}
    truthy = {"yes", "y", "true", "1", "x"}
    for line, raw in enumerate(reader, 2):
        r = {(k or "").strip().lower(): (v or "").strip() for k, v in raw.items() if isinstance(v, str) or v is None}
        r = {k: v[1:] if v[:1] == "'" and v[1:2] in "=+-@" else v for k, v in r.items()}
        if not any(r.values()):
            continue
        errors = []
        gname, cname = r.get("group", ""), r.get("credential", "")
        proto = (r.get("protocol") or "ssh").lower()
        plat = r.get("platform", "").lower()
        if plat not in core.registry.drivers:
            by_label = {d.label.lower(): n for n, d in core.registry.drivers.items()}
            plat = by_label.get(plat, plat)
        if plat not in core.registry.drivers:
            errors.append(f"unknown platform '{r.get('platform', '')}'")
        if cname and cname.lower() not in creds:
            errors.append(f"no credential named '{cname}'")
        port = r.get("port") or ("23" if proto == "telnet" else "22")
        dev = None
        try:
            dev = DeviceIn(name=r["name"], host=r["host"], port=int(port), protocol=proto, platform=plat, site=r.get("site", ""),  # type: ignore[arg-type]
                           credential_id=creds.get(cname.lower()) if cname else None,
                           allow_legacy=r.get("allow_legacy", "").lower() in truthy, allow_telnet=r.get("allow_telnet", "").lower() in truthy,
                           enabled=r.get("enabled", "yes").lower() not in ("no", "n", "false", "0"), notes=r.get("notes", ""),
                           tags=re.split(r"[;|]", r.get("tags", "")),
                           vars={k[4:]: v for k, v in r.items() if k.startswith("var:") and v})  # fmt: skip
        except ValueError as exc:
            for e in exc.errors() if hasattr(exc, "errors") else [{"loc": ["port"], "msg": "not a number"}]:
                errors.append(f"{e['loc'][0] if e['loc'] else 'row'}: {e['msg']}")
        key = r.get("name", "").lower()
        if key and key in seen:
            errors.append("this name appears twice in the file")
        seen.add(key)
        if dev and addr.get((dev.host, dev.port), key) != key:
            errors.append(f"{dev.host}:{dev.port} already belongs to {addr[(dev.host, dev.port)]}")
        if dev:
            addr[(dev.host, dev.port)] = key
        if gname and gname.lower() not in groups:
            new_groups.setdefault(gname.lower(), gname)
        rows.append({"line": line, "name": r.get("name", ""), "host": r.get("host", ""), "platform": plat, "group": gname,
                     "action": "update" if key in known else "add", "errors": errors, "_dev": dev})  # fmt: skip
    bad = sum(1 for r in rows if r["errors"])
    done = False
    if body.commit and rows and not bad:
        with db.tx():
            for low, name in new_groups.items():
                groups[low] = db.insert("groups", name=name[:120])
            try:
                for r in rows:
                    dev = r["_dev"]
                    dev.group_id = groups.get(r["group"].lower()) if r["group"] else None
                    old = known.get(dev.name.lower())
                    save_device(core, dev, old["id"] if old else None)
            except sqlite3.IntegrityError as exc:
                raise unique(exc, "A device") from None
            db.audit(user["username"], "device.import", f"{len(rows)} devices", ip=user["ip"])
        done = True
    for r in rows:
        r.pop("_dev")
    return {"rows": rows, "bad": bad, "ignored_columns": unknown, "new_groups": list(new_groups.values()), "imported": done}


# -- groups and credentials --------------------------------------------------------------------


class GroupIn(BaseModel):
    name: Name
    description: str = Field("", max_length=1000)
    credential_id: int | None = None
    allow_legacy: bool = False
    allow_telnet: bool = False
    vars: dict[str, Any] = {}
    _v = field_validator("vars")(DeviceIn._vars.__func__)  # type: ignore[attr-defined]


@router.get("/groups")
def groups(user: Operator, core: C):
    rows = core.db.all("SELECT g.*, c.name credential_name, (SELECT COUNT(*) FROM devices d WHERE d.group_id=g.id) devices FROM groups g "
                       "LEFT JOIN credentials c ON c.id=g.credential_id ORDER BY g.name")  # fmt: skip
    for r in rows:
        r["vars"] = json.loads(r["vars"])
    return rows


@router.post("/groups")
@router.put("/groups/{gid}")
def group_save(body: GroupIn, user: Admin, core: C, gid: int | None = None):
    check_refs(core, None, body.credential_id)
    f = {**body.model_dump(), "vars": json.dumps(body.vars), "allow_legacy": int(body.allow_legacy), "allow_telnet": int(body.allow_telnet)}
    try:
        if gid is None:
            gid = core.db.insert("groups", **f)
        elif not core.db.update("groups", gid, **f):
            raise not_found("Group")
    except sqlite3.IntegrityError as exc:
        raise unique(exc, "A group") from None
    core.db.audit(user["username"], "group.save", body.name, ip=user["ip"], detail=body.model_dump(exclude={"vars"}))
    return {"id": gid}


@router.delete("/groups/{gid}")
def group_delete(gid: int, user: Admin, core: C):
    g = core.db.one("SELECT name FROM groups WHERE id=?", gid)
    if not g:
        raise not_found("Group")
    core.db.run("DELETE FROM groups WHERE id=?", gid)
    core.db.audit(user["username"], "group.delete", g["name"], ip=user["ip"])
    return {"ok": True}


class CredentialIn(BaseModel):
    """A secret that is None keeps its stored value. An empty string removes it.

    generate_key makes a new key pair here. Its private half is encrypted at once and never leaves the server."""

    name: Name
    username: str = Field(min_length=1, max_length=200)
    password: str | None = Field(None, max_length=2000)
    enable: str | None = Field(None, max_length=2000)
    private_key: str | None = Field(None, max_length=20000)
    key_passphrase: str | None = Field(None, max_length=2000)
    generate_key: Literal["rsa", "ed25519"] | None = None


SECRETS = ("password", "enable", "private_key")


@router.get("/credentials")
def credentials(user: Admin, core: C):
    default = core.db.setting("default_credential_id")
    out = core.db.all("""SELECT id, name, username, updated_at, public_key, password IS NOT NULL has_password, enable IS NOT NULL has_enable,
        private_key IS NOT NULL has_private_key, (SELECT COUNT(*) FROM devices d WHERE d.credential_id=c.id) devices,
        (SELECT COUNT(*) FROM groups g WHERE g.credential_id=c.id) groups FROM credentials c ORDER BY name""")
    return [{**r, "is_default": r["id"] == default} for r in out]


@router.post("/credentials")
@router.put("/credentials/{cid}")
def credential_save(body: CredentialIn, user: Admin, core: C, cid: int | None = None):
    f: dict[str, Any] = {"name": body.name, "username": body.username, "updated_at": time.time()}
    for col in SECRETS:
        v = getattr(body, col)
        if v is not None:
            f[col] = core.vault.seal(v.encode(), f"cred:{col}") if v else None
    if body.private_key == "":
        f |= {"key_passphrase": None, "public_key": ""}
    if body.generate_key:
        if body.private_key:
            raise HTTPException(422, "Either paste a key or have one generated, not both.")
        key = asyncssh.generate_private_key("ssh-rsa", "patina", key_size=3072) if body.generate_key == "rsa" else asyncssh.generate_private_key("ssh-ed25519", "patina")
        f |= core.seal_key(key)
    elif body.private_key:
        try:
            key = asyncssh.import_private_key(body.private_key, body.key_passphrase or None)
        except (asyncssh.KeyImportError, asyncssh.KeyEncryptionError) as exc:
            raise HTTPException(422, f"That private key cannot be used: {exc}") from None
        f |= core.seal_key(key)
    try:
        if cid is None:
            if not body.password and not body.private_key and not body.generate_key:
                raise HTTPException(422, "Use an SSH key, or enter a password.")
            cid = core.db.insert("credentials", **f)
            if core.db.val("SELECT COUNT(*) FROM credentials") == 1:
                core.db.set_setting("default_credential_id", cid)
        elif not core.db.update("credentials", cid, **f):
            raise not_found("Credential")
    except sqlite3.IntegrityError as exc:
        raise unique(exc, "A credential") from None
    core.db.audit(user["username"], "credential.save", body.name, ip=user["ip"],
                  detail={"username": body.username, "changed": [c for c in SECRETS if getattr(body, c) is not None], "new_key": body.generate_key})  # fmt: skip
    return {"id": cid, "public_key": core.db.val("SELECT public_key FROM credentials WHERE id=?", cid)}


@router.post("/credentials/{cid}/default")
def credential_default(cid: int, user: Admin, core: C):
    check_refs(core, None, cid)
    core.db.set_setting("default_credential_id", cid)
    core.db.audit(user["username"], "credential.default", str(cid), ip=user["ip"])
    return {"ok": True}


@router.delete("/credentials/{cid}")
def credential_delete(cid: int, user: Admin, core: C):
    c = core.db.one("SELECT name FROM credentials WHERE id=?", cid)
    if not c:
        raise not_found("Credential")
    core.db.run("DELETE FROM credentials WHERE id=?", cid)
    if core.db.setting("default_credential_id") == cid:
        core.db.set_setting("default_credential_id", None)
    core.db.audit(user["username"], "credential.delete", c["name"], ip=user["ip"])
    return {"ok": True}


# -- configs and diffs -------------------------------------------------------------------------


@router.get("/devices/{did}/configs")
def config_list(did: int, user: Viewer, core: C, kind: Literal["running", "startup"] = "running", limit: Annotated[int, Query(ge=1, le=1000)] = 200):
    return core.db.all("SELECT id, kind, created_at, seen_at, lines, size, origin, cause, added, removed, job_id, pinned, note "
                       "FROM configs WHERE device_id=? AND kind=? ORDER BY id DESC LIMIT ?", did, kind, limit)  # fmt: skip


def reveal_check(core: Core, user: dict, reveal: bool, what: str, device_id: int | None) -> None:
    if not reveal:
        return
    if LEVEL[user["role"]] < 1:
        raise HTTPException(403, "Only operators and admins can show secrets.")
    core.db.audit(user["username"], "secrets.revealed", what, ip=user["ip"], device_id=device_id)


def get_config(core: Core, cid: int) -> dict:
    c = core.db.one("SELECT c.*, d.name device_name, d.baseline_id FROM configs c JOIN devices d ON d.id=c.device_id WHERE c.id=?", cid)
    if not c:
        raise HTTPException(404, "That config version no longer exists. Retention may have removed it.")
    return c


@router.get("/configs/{cid}")
def config_get(cid: int, user: Viewer, core: C, reveal: bool = False):
    c = get_config(core, cid)
    reveal_check(core, user, reveal, f"{c['device_name']} version {cid}", c["device_id"])
    text = core.raw(c) if reveal else core.masked(cid)
    return {**{k: v for k, v in c.items() if k != "body"}, "text": text, "masked": not reveal, "is_baseline": c["baseline_id"] == cid}


@router.get("/export/configs.zip")
def configs_zip(user: Viewer, core: C, reveal: bool = False):
    """The current running config of every device, one text file each."""
    import zipfile

    rows = core.db.all("""SELECT d.id, d.name, d.running_id, g.name group_name FROM devices d LEFT JOIN groups g ON g.id=d.group_id
        WHERE d.running_id IS NOT NULL ORDER BY d.name""")
    reveal_check(core, user, reveal, f"all {len(rows)} current configs (download)", None)
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for r in rows:
            folder, name = (re.sub(r"[^\w.-]+", "_", x or "").strip(".") for x in (r["group_name"] or "No group", r["name"]))
            z.writestr(f"{folder}/{name}-{r['id']}.txt", core.raw(r["running_id"]) if reveal else core.masked(r["running_id"]))
    stamp = time.strftime("%Y%m%d-%H%M")
    return Response(buf.getvalue(), media_type="application/zip", headers={
        "Content-Disposition": f'attachment; filename="patina-configs-{stamp}{"" if reveal else "-masked"}.zip"'})  # fmt: skip


@router.get("/configs/{cid}/download")
def config_download(cid: int, user: Viewer, core: C, reveal: bool = False):
    c = get_config(core, cid)
    reveal_check(core, user, reveal, f"{c['device_name']} version {cid} (download)", c["device_id"])
    stamp = time.strftime("%Y%m%d-%H%M%S", time.localtime(c["created_at"]))
    safe = re.sub(r"[^\w.\-]", "_", c["device_name"])
    return PlainTextResponse(core.raw(c) if reveal else core.masked(cid), headers={
        "Content-Disposition": f'attachment; filename="{safe}-{c["kind"]}-{stamp}{"" if reveal else "-masked"}.txt"'})  # fmt: skip


class ConfigPatch(BaseModel):
    pinned: bool | None = None
    note: str | None = Field(None, max_length=1000)
    baseline: bool | None = None


@router.patch("/configs/{cid}")
def config_patch(cid: int, body: ConfigPatch, user: Operator, core: C):
    c = get_config(core, cid)
    if body.pinned is not None:
        core.db.update("configs", cid, pinned=int(body.pinned))
    if body.note is not None:
        core.db.update("configs", cid, note=body.note)
    if body.baseline is not None:
        core.db.update("devices", c["device_id"], baseline_id=cid if body.baseline else None)
    core.db.audit(user["username"], "config.mark", c["device_name"], ip=user["ip"], device_id=c["device_id"],
                  detail={"version": cid, **body.model_dump(exclude_none=True)})  # fmt: skip
    return {"ok": True}


def resolve_ref(core: Core, ref: str) -> dict:
    """'12' is a version. 'running:5', 'startup:5' and 'baseline:5' are a device's current ones."""
    kind, _, num = ref.rpartition(":")
    if not num.isdigit() or kind not in ("", "running", "startup", "baseline"):
        raise HTTPException(422, f"Bad config reference: {ref}")
    if not kind:
        return get_config(core, int(num))
    d = core.db.one(f"SELECT name, {kind}_id ref FROM devices WHERE id=?", int(num))
    if not d:
        raise not_found("Device")
    if not d["ref"]:
        raise HTTPException(404, f"{d['name']} has no {kind} config stored yet.")
    return get_config(core, d["ref"])


@router.get("/diff")
def diff(user: Viewer, core: C, left: str, right: str, noise: bool = False, reveal: bool = False):
    a, b = resolve_ref(core, left), resolve_ref(core, right)
    reveal_check(core, user, reveal, f"diff of versions {a['id']} and {b['id']}", b["device_id"])

    def text(c: dict) -> str:
        t = core.raw(c) if reveal else core.masked(c["id"])
        return t if noise else core.normalized(c["platform"], t)

    meta = ("id", "device_id", "device_name", "kind", "created_at", "origin", "cause", "lines", "platform")
    return {"left": {k: a[k] for k in meta}, "right": {k: b[k] for k in meta}, "masked": not reveal, "noise": noise,
            **diffing.rows(text(a), text(b))}  # fmt: skip


class SearchIn(BaseModel):
    text: str = Field(min_length=1, max_length=500)
    regex: bool = False
    case: bool = False
    invert: bool = False
    target: dict[str, Any] = {"all": True}
    limit: int = Field(200, ge=1, le=2000)


@router.post("/search")
def search(body: SearchIn, user: Viewer, core: C):
    """Searches masked text, so a search can never be used to guess a secret."""
    try:
        pattern = search_pattern(body.text, body.regex, body.case)
    except DriverError as exc:
        raise HTTPException(422, str(exc)) from None
    started = time.time()
    hits, searched, matched, lines_found = [], 0, 0, 0
    for did in core.select(body.target):
        d = core.db.one("SELECT id, name, host, platform, site, running_id FROM devices WHERE id=?", did)
        if not d or not d["running_id"]:
            continue
        searched += 1
        lines = core.masked(d["running_id"]).split("\n")
        found = []
        try:
            for n, ln in enumerate(lines):
                if pattern.search(ln, timeout=1):
                    found.append(n)
        except TimeoutError:
            raise HTTPException(422, "That pattern is too slow, so the search was stopped. Simplify it.") from None
        if time.time() - started > 60:
            raise HTTPException(422, "The search took longer than 60 s and was stopped. Narrow the scope or simplify the pattern.")
        if body.invert:
            if not found:
                matched += 1
                hits.append({**d, "lines": []})
            continue
        if found:
            matched += 1
            lines_found += len(found)
            if len(hits) < body.limit:
                parents = [_parent(lines, n) for n in found[:20]]
                hits.append({**d, "count": len(found), "lines": [
                    {"n": n + 1, "text": lines[n], "parent": p} for n, p in zip(found[:20], parents, strict=True)]})  # fmt: skip
    return {"hits": hits[: body.limit], "devices": matched, "lines": lines_found, "searched": searched, "ms": int((time.time() - started) * 1000)}


def _parent(lines: list[str], n: int) -> str:
    depth = len(lines[n]) - len(lines[n].lstrip())
    for i in range(n - 1, max(-1, n - 400), -1):
        if depth and lines[i].strip() and len(lines[i]) - len(lines[i].lstrip()) < depth:
            return lines[i].strip()
    return ""


# -- backup, push, restore ---------------------------------------------------------------------


class TargetIn(BaseModel):
    all: bool = False
    device_ids: list[int] = []
    group_ids: list[int] = []
    sites: list[str] = []
    tags: list[str] = []
    platforms: list[str] = []


@router.post("/target/count")
def target_count(body: TargetIn, user: Viewer, core: C):
    ids = core.select(body.model_dump())
    rows = core.db.all("SELECT id, name, platform, host FROM devices ORDER BY name COLLATE NOCASE")
    pick = set(ids)
    return {"count": len(ids), "devices": [r for r in rows if r["id"] in pick]}


@router.post("/safety")
def safety(body: TargetIn, user: Operator, core: C):
    """Which of these devices can undo a bad change by themselves."""
    out = []
    for did in core.select(body.model_dump()):
        d = core.device(did)
        if d["platform"] not in core.registry.drivers:
            continue
        drv = core.driver(d["platform"])
        if drv.safety.get("requires") and not d["running_id"]:
            s = {"level": "unknown", "label": "Not known yet", "detail": "Back the device up first."}
        else:
            s = ops.safety_status(drv, core.raw(d["running_id"]) if drv.safety.get("requires") else "")
        out.append({"id": did, "name": d["name"], **s})
    return out


@router.post("/backup")
async def backup(body: TargetIn, user: Operator, core: C, request: Request):
    ids = core.select(body.model_dump())
    try:
        jid = request.app.state.jobs.backup(ids, user["username"])
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from None
    core.db.audit(user["username"], "backup.start", f"{len(ids)} devices", ip=user["ip"], job_id=jid)
    return {"job_id": jid}


class Rollout(BaseModel):
    save: bool = False
    use_safety: bool = True
    revert_minutes: int | None = Field(None, ge=2, le=60)  # None takes the setting.
    stop_on_error: bool = True
    answer_prompts: bool = False
    canary_ids: list[int] = []
    pause_after_canary: bool = True
    batch_size: int = Field(10, ge=1, le=1000)
    stop_after: int = Field(1, ge=1, le=100000)


class PushIn(BaseModel):
    title: str = Field("", max_length=200)
    target: TargetIn
    mode: Literal["config", "exec"] = "config"
    body: str = Field(min_length=1, max_length=2_000_000)
    vars: dict[str, Any] = {}
    device_vars: dict[int, dict[str, Any]] = {}
    options: Rollout = Rollout()


def warnings_for(core: Core, platform: str, units: list[str], extra: list[str] | None = None) -> list[str]:
    drv = core.driver(platform)
    out = list(extra or [])
    for u in units:
        for ln in u.split("\n"):
            if any(p.search(ln, timeout=RE_TIMEOUT) for p in drv.dangerous_re):
                out.append(f"Can interrupt service: {core.masker.mask_line(drv, ln.strip())[:120]}")
                break
    return out[:30]


def preview(core: Core, plan_id: int, items: list[dict], options: dict, title: str) -> dict:
    return {"id": plan_id, "title": title, "options": options, "devices": items, "device_count": sum(1 for i in items if not i["error"]),
            "errors": sum(1 for i in items if i["error"])}  # fmt: skip


def new_plan(core: Core, user: dict, kind: str, title: str, opts: dict, payloads: dict[int, dict], items: list[dict]) -> dict:
    """Store the plan and add the commands that Patina itself sends around the user's lines."""
    opts["revert_minutes"] = opts["revert_minutes"] or core.db.setting("revert_minutes")
    pid = core.db.insert("plans", user_id=user["id"], created_at=time.time(), type=kind, title=title, options=json.dumps(opts),
                         body=b"", device_count=len(payloads))  # fmt: skip
    for item in items:
        if pl := payloads.get(item["id"]):
            d = core.device(item["id"])
            drv = core.driver(d["platform"])
            running = core.raw(d["running_id"]) if d["running_id"] else ""
            spec = ops.ChangeSpec([], pl["mode"], opts["save"], opts["use_safety"], opts["revert_minutes"], name=f"patina-{pid}")
            item["frame"] = pl["frame"] = ops.framing(drv, running, spec)
            item["save_note"] = "" if item["frame"]["save"] else drv.data["save_note"]
    core.db.update("plans", pid, body=core.vault.seal_text(json.dumps(payloads), "plan"))
    return preview(core, pid, items, opts, title)


@router.post("/plans/push")
def plan_push(body: PushIn, user: Operator, core: C):
    """Work out exactly what each device would get. Nothing is sent. The result is stored, and only it can be run."""
    ids = core.select(body.target.model_dump())
    if not ids:
        raise HTTPException(422, "No enabled devices match this selection.")
    items, payloads = [], {}
    for did in ids:
        d = core.device(did)
        drv = core.driver(d["platform"])
        item = {"id": did, "name": d["name"], "host": d["host"], "platform": d["platform"], "error": "", "units": [], "warnings": [], "safety": None,
                "last_success": d["last_success"]}  # fmt: skip
        items.append(item)
        try:
            text = render_template(body.body, core.variables(d, body.vars, body.device_vars.get(did)))
            if re.search(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", text):
                raise ValueError("The text contains control characters, which a device could act on.")
            units = textproc.split_units(drv, text)
            if not units:
                raise ValueError("Nothing to send after filling in the variables.")
            core.target(d)
            entering = {drv.config_mode["enter"].lower(), "conf t", "configure terminal"}
            if body.mode == "config" and units[0].strip().lower() in entering:
                raise ValueError(f'Leave out "{units[0].strip()}". Patina enters and leaves config mode itself.')
        except (ValueError, PatinaError) as exc:
            item["error"] = str(exc)
            continue
        item["units"] = [core.masker.mask(drv, u) for u in units]
        item["warnings"] = warnings_for(core, d["platform"], units)
        if body.mode == "exec":
            safe = ops.is_read_only(units)
            item["read_only"] = safe
            item["safety"] = {"active": safe, "label": "Read-only commands" if safe else "None: commands run directly",
                              "detail": "These commands only show information." if safe else "Commands take effect when they run."}  # fmt: skip
        elif d["running_id"]:
            item["safety"] = ops.safety_status(drv, core.raw(d["running_id"]))
        else:
            item["error"] = "Patina has no backup of this device, so it cannot show exactly what would be sent. Back it up first."
            item["units"] = []
            continue
        payloads[did] = {"units": units, "mode": body.mode}
    opts = body.options.model_dump()
    opts["canary_ids"] = [i for i in opts["canary_ids"] if i in payloads]
    title = body.title or f"Push to {len(payloads)} device{'s' if len(payloads) != 1 else ''}"
    return new_plan(core, user, "push", title, opts, payloads, items)


class RestoreIn(BaseModel):
    config_id: int
    device_id: int | None = None
    refresh: bool = True
    options: Rollout = Rollout()


@router.post("/plans/restore")
async def plan_restore(body: RestoreIn, user: Operator, core: C, request: Request):
    import asyncio

    target = get_config(core, body.config_id)
    d = core.device(body.device_id or target["device_id"])
    if target["platform"] != d["platform"]:
        raise HTTPException(422, f"That version is from {target['platform']}, but {d['name']} is {d['platform']}.")
    drv = core.driver(d["platform"])
    method = (drv.restore or {}).get("method")
    if not method:
        raise HTTPException(422, f"Restore is not available for {drv.label}. Push the commands you need instead.")
    if body.refresh or not d["running_id"]:
        # Plan from the config as it is now, not as it was at the last backup.
        jid = request.app.state.jobs.backup([d["id"]], user["username"], f"Read {d['name']} before a restore", "manual")
        await request.app.state.jobs.wait(jid)
        jd = core.db.one("SELECT status, message FROM job_devices WHERE job_id=?", jid)
        if not jd or jd["status"] != "ok":
            raise HTTPException(502, f"Patina could not read the current config of {d['name']}: {jd['message'] if jd else 'unknown error'}")
        d = core.device(d["id"])
    now, want = core.raw(d["running_id"]), core.raw(target)
    notes: list[str] = []
    if method == "load_override":
        units = [ln for ln in textproc.normalize(drv, want).rstrip("\n").split("\n")]
        mode = "load"
        notes.append("The whole config is replaced in the candidate, checked, then committed. Only the differences take effect.")
        same = core.normalized(d["platform"], now) == core.normalized(d["platform"], want)
    else:
        plan = await asyncio.to_thread(restore.delta, drv, now, want)
        units, mode = plan.lines, "config"
        notes += plan.notes
        notes.append("Patina sends only the commands that undo the differences. Check their order before you run them.")
        same = not units
    if same:
        raise HTTPException(409, f"{d['name']} already matches this version. There is nothing to restore.")
    opts = {**body.options.model_dump(), "canary_ids": []}
    when = time.strftime("%Y-%m-%d %H:%M", time.localtime(target["created_at"]))
    title = f"Restore {d['name']} to {when}"
    item = {"id": d["id"], "name": d["name"], "host": d["host"], "platform": d["platform"], "error": "",
            "units": core.masker.mask(drv, "\n".join(units)).split("\n") if mode == "load" else [core.masker.mask(drv, u) for u in units],
            "warnings": [] if mode == "load" else warnings_for(core, d["platform"], units), "notes": notes,
            "safety": ops.safety_status(drv, now), "last_success": d["last_success"], "current_id": d["running_id"],
            "target_id": target["id"], "load": mode == "load"}  # fmt: skip
    return new_plan(core, user, "restore", title, opts, {d["id"]: {"units": units, "mode": mode, "target_id": target["id"]}}, [item])


def own_plan(core: Core, pid: int, user: dict) -> dict:
    p = core.db.one("SELECT * FROM plans WHERE id=?", pid)
    if not p or p["user_id"] != user["id"]:
        raise HTTPException(404, "That preview no longer exists. Preview the change again.")
    return p


@router.get("/plans/{pid}/reveal/{did}")
def plan_reveal(pid: int, did: int, user: Operator, core: C):
    p = own_plan(core, pid, user)
    payload = json.loads(core.vault.unseal_text(p["body"], "plan")).get(str(did))
    if not payload:
        raise not_found("Device in this preview")
    reveal_check(core, user, True, f"preview {pid}", did)
    return {"units": payload["units"]}


class RunIn(BaseModel):
    confirm_count: int
    save: bool | None = None  # The only choice left after the preview. Anything else would change what was shown.


@router.post("/plans/{pid}/run")
async def plan_run(pid: int, body: RunIn, user: Operator, core: C, request: Request):
    p = own_plan(core, pid, user)
    if time.time() - p["created_at"] > 3600:
        raise HTTPException(409, "This preview is more than an hour old. Preview the change again.")
    if body.confirm_count != p["device_count"]:
        raise HTTPException(409, f"This change goes to {p['device_count']} device(s), but {body.confirm_count} was confirmed. Nothing was sent.")
    if not core.db.run("UPDATE plans SET used=1 WHERE id=? AND used=0", pid):
        raise HTTPException(409, "This preview has already been run. Preview the change again to repeat it.")
    payloads = {int(k): v for k, v in json.loads(core.vault.unseal_text(p["body"], "plan")).items()}
    opts = json.loads(p["options"])
    if body.save is not None:
        opts["save"] = body.save
    ids = [i for i in payloads if core.db.val("SELECT enabled FROM devices WHERE id=?", i)]
    canary = [i for i in opts["canary_ids"] if i in ids]
    rest = [i for i in ids if i not in canary]
    batches = {i: 0 for i in canary}
    size = opts["batch_size"]
    batches.update({i: 1 + n // size for n, i in enumerate(rest)})
    opts.update(name=f"patina-{pid}", canary=bool(canary), parallel=min(size, int(core.db.setting("concurrency"))))
    try:
        jid = request.app.state.jobs.create(p["type"], p["title"], [*canary, *rest], user["username"], opts, payloads, batches)
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from None
    core.db.run("UPDATE plans SET body=x'' WHERE id=?", pid)
    core.db.audit(user["username"], f"{p['type']}.start", p["title"], ip=user["ip"], job_id=jid,
                  detail={"devices": len(ids), **{k: v for k, v in opts.items() if k != "canary_ids"}})  # fmt: skip
    return {"job_id": jid}


# -- jobs --------------------------------------------------------------------------------------


@router.get("/jobs")
def jobs(user: Viewer, core: C, type: str = "", active: bool = False, limit: Annotated[int, Query(ge=1, le=200)] = 50, offset: Annotated[int, Query(ge=0)] = 0):
    where, args = "WHERE (?='' OR type=?)" + (" AND status IN ('queued','running','paused')" if active else ""), [type, type]
    rows = core.db.all(f"""SELECT j.id, j.type, j.title, j.status, j.created_by, j.created_at, j.started_at, j.finished_at, j.message,
        (SELECT COUNT(*) FROM job_devices x WHERE x.job_id=j.id) total,
        (SELECT COUNT(*) FROM job_devices x WHERE x.job_id=j.id AND x.status='ok') ok,
        (SELECT COUNT(*) FROM job_devices x WHERE x.job_id=j.id AND x.status IN ('failed','reverted','unknown','skipped','interrupted')) bad
        FROM jobs j {where} ORDER BY j.id DESC LIMIT ? OFFSET ?""", *args, limit, offset)  # fmt: skip
    return {"items": rows, "total": core.db.val(f"SELECT COUNT(*) FROM jobs {where}", *args)}


@router.get("/jobs/{jid}")
def job(jid: int, user: Viewer, core: C, status: str = "", limit: Annotated[int, Query(ge=1, le=500)] = 200, offset: Annotated[int, Query(ge=0)] = 0):
    j = core.db.one("SELECT * FROM jobs WHERE id=?", jid)
    if not j:
        raise not_found("Job")
    j["options"] = json.loads(j["options"])
    counts = {r["status"]: r["n"] for r in core.db.all("SELECT status, COUNT(*) n FROM job_devices WHERE job_id=? GROUP BY status", jid)}
    want = {"bad": "('failed','reverted','unknown','skipped','interrupted')", "ok": "('ok')", "waiting": "('pending','cancelled')",
            "running": "('running')"}.get(status)  # fmt: skip
    rows = core.db.all("SELECT id, device_id, device_name, batch, status, stage, started_at, finished_at, message, error_kind, sent, total, pre_id, "
                       "post_id, result IS NOT NULL has_result FROM job_devices WHERE job_id=?" + (f" AND status IN {want}" if want else "")
                       + " ORDER BY CASE status WHEN 'running' THEN 0 WHEN 'unknown' THEN 1 WHEN 'failed' THEN 2 WHEN 'reverted' THEN 3 "
                       "WHEN 'skipped' THEN 4 WHEN 'interrupted' THEN 5 WHEN 'pending' THEN 7 WHEN 'cancelled' THEN 8 ELSE 6 END, batch, id LIMIT ? OFFSET ?",
                       jid, limit, offset)  # fmt: skip
    return {**j, "counts": counts, "total": sum(counts.values()), "devices": rows}


@router.get("/jobs/{jid}/devices/{jdid}")
def job_device(jid: int, jdid: int, user: Viewer, core: C):
    r = core.db.one("SELECT * FROM job_devices WHERE id=? AND job_id=?", jdid, jid)
    if not r:
        raise not_found("Job result")
    result = json.loads(core.vault.unseal_text(r["result"], "result")) if r["result"] else None
    units = None
    if r["payload"] and r["device_id"]:
        p = json.loads(core.vault.unseal_text(r["payload"], "payload"))
        plat = core.db.val("SELECT platform FROM devices WHERE id=?", r["device_id"])
        units = core.mask(plat, "\n".join(p["units"])).split("\n")
    return {**{k: v for k, v in r.items() if k not in ("payload", "result")}, "result": result, "units": units}


@router.post("/jobs/{jid}/cancel")
async def job_cancel(jid: int, user: Operator, core: C, request: Request):
    if not request.app.state.jobs.cancel(jid):
        raise HTTPException(409, "This job is not running.")
    core.db.audit(user["username"], "job.cancel", str(jid), ip=user["ip"], job_id=jid)
    return {"ok": True}


@router.post("/jobs/{jid}/resume")
async def job_resume(jid: int, user: Operator, core: C, request: Request):
    if not request.app.state.jobs.resume(jid):
        raise HTTPException(409, "This job is not paused.")
    core.db.audit(user["username"], "job.resume", str(jid), ip=user["ip"], job_id=jid)
    return {"ok": True}


@router.post("/jobs/{jid}/retry")
async def job_retry(jid: int, user: Operator, core: C, request: Request):
    j = core.db.one("SELECT type FROM jobs WHERE id=?", jid)
    if not j or j["type"] != "backup":
        raise HTTPException(409, "Only backups can be retried. Preview a push again instead.")
    ids = [r["device_id"] for r in core.db.all("SELECT device_id FROM job_devices WHERE job_id=? AND status NOT IN ('ok','running','pending') "
                                               "AND device_id IS NOT NULL", jid)]  # fmt: skip
    try:
        return {"job_id": request.app.state.jobs.backup(ids, user["username"], f"Retry {len(ids)} from job {jid}")}
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from None


# -- templates and schedules -------------------------------------------------------------------


class TemplateIn(BaseModel):
    name: Name
    description: str = Field("", max_length=1000)
    platform: str = ""
    mode: Literal["config", "exec"] = "config"
    body: str = Field(min_length=1, max_length=2_000_000)


@router.get("/templates")
def templates(user: Operator, core: C):
    return core.db.all("SELECT * FROM templates ORDER BY name")


@router.post("/templates")
@router.put("/templates/{tid}")
def template_save(body: TemplateIn, user: Operator, core: C, tid: int | None = None):
    if body.platform:
        check_refs(core, None, None, body.platform)
    f = {**body.model_dump(), "updated_at": time.time()}
    try:
        if tid is None:
            tid = core.db.insert("templates", **f)
        elif not core.db.update("templates", tid, **f):
            raise not_found("Template")
    except sqlite3.IntegrityError as exc:
        raise unique(exc, "A template") from None
    core.db.audit(user["username"], "template.save", body.name, ip=user["ip"])
    return {"id": tid}


@router.delete("/templates/{tid}")
def template_delete(tid: int, user: Operator, core: C):
    if not core.db.run("DELETE FROM templates WHERE id=?", tid):
        raise not_found("Template")
    core.db.audit(user["username"], "template.delete", str(tid), ip=user["ip"])
    return {"ok": True}


class ScheduleIn(BaseModel):
    name: Name
    cron: str = Field(max_length=100)
    target: TargetIn
    enabled: bool = True


@router.get("/schedules")
def schedules(user: Viewer, core: C):
    rows = core.db.all("SELECT s.*, j.status last_status FROM schedules s LEFT JOIN jobs j ON j.id=s.last_job_id ORDER BY s.name")
    for r in rows:
        r["target"] = json.loads(r["target"])
        r["count"] = len(core.select(r["target"]))
    return rows


@router.get("/cron")
def cron_preview(user: Viewer, expr: str):
    try:
        t, out = time.time(), []
        for _ in range(3):
            t = cron.next_run(expr, t)
            out.append(t)
        return {"next": out}
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from None


@router.post("/schedules")
@router.put("/schedules/{sid}")
def schedule_save(body: ScheduleIn, user: Operator, core: C, sid: int | None = None):
    try:
        nxt = cron.next_run(body.cron, time.time())
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from None
    f = {"name": body.name, "cron": body.cron, "target": json.dumps(body.target.model_dump()), "enabled": int(body.enabled),
         "next_run": nxt if body.enabled else None}  # fmt: skip
    try:
        if sid is None:
            sid = core.db.insert("schedules", **f)
        elif not core.db.update("schedules", sid, **f):
            raise not_found("Schedule")
    except sqlite3.IntegrityError as exc:
        raise unique(exc, "A schedule") from None
    core.db.audit(user["username"], "schedule.save", body.name, ip=user["ip"], detail={"cron": body.cron, "enabled": body.enabled})
    return {"id": sid}


@router.delete("/schedules/{sid}")
def schedule_delete(sid: int, user: Operator, core: C):
    s = core.db.one("SELECT name FROM schedules WHERE id=?", sid)
    if not s:
        raise not_found("Schedule")
    core.db.run("DELETE FROM schedules WHERE id=?", sid)
    core.db.audit(user["username"], "schedule.delete", s["name"], ip=user["ip"])
    return {"ok": True}


# -- compliance --------------------------------------------------------------------------------


class RuleIn(BaseModel):
    name: Name
    description: str = Field("", max_length=2000)
    severity: Literal["critical", "high", "medium", "low"] = "medium"
    platforms: list[str] = []
    group_ids: list[int] = []
    kind: Literal["must", "must_not"]
    pattern: str = Field(min_length=1, max_length=2000)
    is_regex: bool = True
    section: str = Field("", max_length=1000)
    fix: str = Field("", max_length=20000)
    enabled: bool = True
    controls: dict[str, list[str]] | None = None  # None keeps what is stored.


def rule_row(body: RuleIn) -> dict:
    try:
        if body.is_regex:
            compile_re(body.pattern)
        if body.section:
            compile_re(body.section)
        controls = {} if body.controls is None else {"controls": json.dumps(frameworks.clean(body.controls))}
    except (DriverError, ValueError) as exc:
        raise HTTPException(422, str(exc)) from None
    return {**body.model_dump(exclude={"controls"}), **controls, "platforms": json.dumps(body.platforms), "group_ids": json.dumps(body.group_ids),
            "is_regex": int(body.is_regex), "enabled": int(body.enabled)}  # fmt: skip


def rule_out(r: dict) -> dict:
    return {**r, "platforms": json.loads(r["platforms"]), "group_ids": json.loads(r["group_ids"]), "controls": json.loads(r["controls"])}


@router.get("/rules")
def rules(user: Viewer, core: C):
    rows = core.db.all("""SELECT r.*, (SELECT COUNT(*) FROM findings f WHERE f.rule_id=r.id AND f.status='pass') pass,
        (SELECT COUNT(*) FROM findings f WHERE f.rule_id=r.id AND f.status='fail') fail,
        (SELECT COUNT(*) FROM findings f WHERE f.rule_id=r.id AND f.status='error') error
        FROM rules r ORDER BY CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 ELSE 3 END, r.name""")
    return [rule_out(r) for r in rows]


@router.post("/rules")
@router.put("/rules/{rid}")
def rule_save(body: RuleIn, user: Operator, core: C, rid: int | None = None):
    f = rule_row(body)
    try:
        if rid is None:
            rid = core.db.insert("rules", **f)
        elif not core.db.update("rules", rid, **f):
            raise not_found("Rule")
    except sqlite3.IntegrityError as exc:
        raise unique(exc, "A rule") from None
    core.db.audit(user["username"], "rule.save", body.name, ip=user["ip"])
    compliance.check_all(core)
    return {"id": rid}


class FrameworksIn(BaseModel):
    enabled: list[str]


@router.get("/frameworks")
def frameworks_list(user: Viewer, core: C):
    return frameworks.report(core)


@router.put("/frameworks")
def frameworks_save(body: FrameworksIn, user: Operator, core: C):
    if set(body.enabled) - set(frameworks.FRAMEWORKS):
        raise HTTPException(422, "Unknown framework.")
    added = frameworks.switch(core, body.enabled)
    core.db.audit(user["username"], "compliance.frameworks", ", ".join(body.enabled) or "none", ip=user["ip"], detail={"rules_added": added})
    if added:
        compliance.check_all(core)
    return {"added": added}


@router.post("/rules/test")
def rule_test(body: RuleIn, user: Operator, core: C):
    """Try a rule against current configs without saving it."""
    r = rule_row(body)
    out = {"pass": 0, "fail": 0, "na": 0, "error": 0, "examples": []}
    for d in core.db.all("SELECT id, name, platform, group_id, running_id FROM devices WHERE running_id IS NOT NULL ORDER BY name"):
        if (body.platforms and d["platform"] not in body.platforms) or (body.group_ids and d["group_id"] not in body.group_ids):
            continue
        # The masked text is used here, so that a rule under test cannot be used to guess secrets.
        status, detail = compliance.evaluate(r, core.masked(d["running_id"]))
        out[status] += 1
        if status in ("fail", "error") and len(out["examples"]) < 5:
            out["examples"].append({"device": d["name"], "detail": detail[:3]})
        if out["error"] > 2:
            break
    return out


@router.delete("/rules/{rid}")
def rule_delete(rid: int, user: Operator, core: C):
    r = core.db.one("SELECT name FROM rules WHERE id=?", rid)
    if not r:
        raise not_found("Rule")
    core.db.run("DELETE FROM rules WHERE id=?", rid)
    core.db.audit(user["username"], "rule.delete", r["name"], ip=user["ip"])
    return {"ok": True}


def findings_of(core: Core, where: str = "", *args) -> list[dict]:
    rows = core.db.all(f"""SELECT f.*, r.name rule, r.severity, r.fix, r.description, r.controls, d.name device, d.platform, d.site FROM findings f
        JOIN rules r ON r.id=f.rule_id JOIN devices d ON d.id=f.device_id {where}
        ORDER BY f.status='fail' DESC, CASE r.severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 ELSE 3 END, r.name, d.name""", *args)  # fmt: skip
    for r in rows:
        r["detail"] = json.loads(r["detail"])
    return rows


@router.get("/findings")
def findings(user: Viewer, core: C, rule_id: int | None = None, status: str = "fail", framework: str = "", control: str = ""):
    rows = findings_of(core, "WHERE f.status=? AND (? IS NULL OR f.rule_id=?)", status, rule_id, rule_id)
    return [r for r in rows if in_scope(r, framework, control)][:5000]


def in_scope(row: dict, framework: str, control: str = "") -> bool:
    if not framework:
        return True
    ids = json.loads(row["controls"]).get(framework, [])
    return control in ids if control else bool(ids)


@router.get("/export/compliance.csv")
def findings_csv(user: Viewer, core: C, framework: str = ""):
    if framework and framework not in frameworks.FRAMEWORKS:
        raise HTTPException(422, "Unknown framework.")
    shown = [framework] if framework else frameworks.enabled(core)
    names = [f"{frameworks.FRAMEWORKS[f]['name']} {frameworks.FRAMEWORKS[f]['version']}" for f in shown]
    rows = [[f["device"], f["platform"], f["site"], f["rule"], f["severity"], {"na": "not applicable"}.get(f["status"], f["status"]),
             "; ".join(f"{x['text']} ({x['why']})".strip() for x in f["detail"]),
             time.strftime("%Y-%m-%d %H:%M", time.localtime(f["since"])), time.strftime("%Y-%m-%d %H:%M", time.localtime(f["checked_at"])),
             *("; ".join(json.loads(f["controls"]).get(x, [])) for x in shown)]
            for f in findings_of(core) if in_scope(f, framework)]  # fmt: skip
    return to_csv(["device", "platform", "site", "rule", "severity", "result", "evidence", "since", "checked", *names], rows, f"patina-compliance{'-' + framework if framework else ''}.csv")


# -- alerts ------------------------------------------------------------------------------------


class ChannelIn(BaseModel):
    name: Name
    type: Literal["email", "webhook"]
    config: dict[str, Any]
    secret: str | None = Field(None, max_length=2000)
    events: list[str]
    enabled: bool = True


def channel_config(body: ChannelIn) -> dict:
    c = body.config
    if set(body.events) - set(EVENTS):
        raise HTTPException(422, "Unknown event.")
    if body.type == "webhook":
        if not re.match(r"^https?://[^\s/]+", str(c.get("url", ""))):
            raise HTTPException(422, "Enter a webhook URL that starts with https:// or http://.")
        return {"url": c["url"].strip()}
    to = [a.strip() for a in (c.get("recipients") or []) if a.strip()]
    if not c.get("host") or not to or not c.get("sender"):
        raise HTTPException(422, "Email needs an SMTP server, a sender and at least one recipient.")
    if any(re.search(r"[\s<>]", a) or "@" not in a for a in [*to, c["sender"]]):
        raise HTTPException(422, "Check the email addresses.")
    try:
        port = int(c.get("port") or 587)
    except ValueError:
        raise HTTPException(422, "The SMTP port must be a number.") from None
    if c.get("security", "starttls") not in ("starttls", "tls", "none"):
        raise HTTPException(422, "Unknown mail security setting.")
    return {"host": c["host"].strip(), "port": port, "security": c.get("security", "starttls"), "username": c.get("username", ""),
            "sender": c["sender"], "recipients": to}  # fmt: skip


@router.get("/channels")
def channels(user: Admin, core: C):
    rows = core.db.all("SELECT id, name, type, config, secret IS NOT NULL has_secret, events, enabled FROM channels ORDER BY name")
    return {"items": [{**r, "config": json.loads(r["config"]), "events": json.loads(r["events"])} for r in rows],
            "deliveries": core.db.all("SELECT * FROM deliveries ORDER BY id DESC LIMIT 50")}  # fmt: skip


@router.post("/channels")
@router.put("/channels/{cid}")
def channel_save(body: ChannelIn, user: Admin, core: C, cid: int | None = None):
    f: dict[str, Any] = {"name": body.name, "type": body.type, "config": json.dumps(channel_config(body)), "events": json.dumps(body.events),
                         "enabled": int(body.enabled)}  # fmt: skip
    if body.secret is not None:
        f["secret"] = core.vault.seal(body.secret.encode(), "channel") if body.secret else None
    try:
        if cid is None:
            cid = core.db.insert("channels", **f)
        elif not core.db.update("channels", cid, **f):
            raise not_found("Alert channel")
    except sqlite3.IntegrityError as exc:
        raise unique(exc, "An alert channel") from None
    core.db.audit(user["username"], "channel.save", body.name, ip=user["ip"])
    return {"id": cid}


@router.post("/channels/{cid}/test")
async def channel_test(cid: int, user: Admin, core: C, request: Request):
    ch = core.db.one("SELECT * FROM channels WHERE id=?", cid)
    if not ch:
        raise not_found("Alert channel")
    error = await request.app.state.alerts.attempt(ch, "test", "Test alert from Patina", [f"Sent by {user['username']}. If you can read this, the channel works."])
    core.db.insert("deliveries", ts=time.time(), channel=ch["name"], event="test", title="Test alert", status="failed" if error else "sent", error=error)
    if error:
        raise HTTPException(502, error)
    return {"ok": True}


@router.delete("/channels/{cid}")
def channel_delete(cid: int, user: Admin, core: C):
    if not core.db.run("DELETE FROM channels WHERE id=?", cid):
        raise not_found("Alert channel")
    core.db.audit(user["username"], "channel.delete", str(cid), ip=user["ip"])
    return {"ok": True}


# -- settings ----------------------------------------------------------------------------------

LIMITS = {"concurrency": (1, 500), "device_timeout": (30, 7200), "silence_timeout": (3, 600), "connect_timeout": (2, 120), "keep_versions": (0, 100000),
          "keep_days": (0, 36500), "stale_hours": (1, 8760), "old_days": (1, 3650), "revert_minutes": (2, 60), "syslog_port": (1, 65535), "syslog_delay": (0, 3600), "session_hours": (1, 720)}  # fmt: skip


@router.get("/settings")
def settings_get(user: Admin, core: C, request: Request):
    s = request.app.state.scheduler.syslog
    return {"key": {"where": core.key.label, "strong": core.key.strong, "recovery_saved_at": core.db.setting("_recovery_saved_at")},
            "values": core.db.settings(), "limits": LIMITS, "home": str(core.home), "syslog": {"listening": bool(s.transport), "error": s.error, "received": s.received},
            "database_size": core.db.val("SELECT page_count * page_size FROM pragma_page_count(), pragma_page_size()")}  # fmt: skip


@router.get("/updates")
async def updates(user: Admin, request: Request):
    return await request.app.state.updates.status()


@router.post("/updates/check")
async def updates_check(user: Admin, request: Request):
    await request.app.state.updates.check()
    return await request.app.state.updates.status()


class InstallIn(BaseModel):
    version: str = Field(max_length=30)


@router.post("/updates/install")
async def updates_install(user: Admin, request: Request, body: InstallIn):
    await request.app.state.updates.install(body.version, user)
    return {}


@router.put("/settings")
async def settings_put(user: Admin, core: C, request: Request, body: Annotated[dict[str, Any], Body()]):
    clean = {}
    for k, v in body.items():
        if k not in DEFAULTS or k == "default_credential_id":
            raise HTTPException(422, f"Unknown setting: {k}")
        if k in LIMITS:
            lo, hi = LIMITS[k]
            if isinstance(v, bool) or not isinstance(v, int) or not lo <= v <= hi:
                raise HTTPException(422, f"{k.replace('_', ' ').capitalize()} must be a whole number from {lo} to {hi}.")
        elif isinstance(DEFAULTS[k], bool):
            v = bool(v)
        else:
            v = str(v).strip()[:300]
            if k == "base_url" and v and not re.match(r"^https?://\S+$", v):
                raise HTTPException(422, "The address must start with https:// or http://.")
            if k == "syslog_bind":
                try:
                    ipaddress.ip_address(v)
                except ValueError:
                    raise HTTPException(422, "The syslog listen address must be an IP address.") from None
        clean[k] = v
    now = {**core.db.settings(), **clean}
    if now["old_days"] * 24 <= now["stale_hours"]:
        raise HTTPException(422, "A backup must turn yellow (hours) before it turns red (days).")
    with core.db.tx():
        for k, v in clean.items():
            core.db.set_setting(k, v)
    core.db.audit(user["username"], "settings.save", ip=user["ip"], detail=clean)
    if any(k.startswith("syslog") for k in clean):
        await request.app.state.scheduler.syslog.apply()
    return {"ok": True, "syslog_error": request.app.state.scheduler.syslog.error}


class LogoIn(BaseModel):
    data: str = Field(max_length=2_000_000)  # Base64. An empty string removes the logo.


@router.put("/brand/logo")
def logo_save(body: LogoIn, user: Admin, core: C):
    try:
        brand.save_logo(core.db, body.data)
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from None
    core.db.audit(user["username"], "settings.logo", "saved" if body.data else "removed", ip=user["ip"])
    return {"ok": True}


@router.get("/brand/logo")
def logo(core: C):
    """Shown on the sign-in page, so it needs no login."""
    kind, data = brand.logo(core.db)
    if not data:
        raise not_found("Logo")
    # An SVG can hold scripts. As an image it cannot run them, and this stops it when the address is opened directly.
    return Response(data, media_type=kind, headers={"Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; sandbox"})


class FilterIn(BaseModel):
    platform: str = ""
    pattern: str = Field(min_length=1, max_length=1000)
    note: str = Field("", max_length=300)
    enabled: bool = True


@router.get("/filters")
def filters(user: Operator, core: C):
    saved = core.db.all("SELECT * FROM filters ORDER BY platform, pattern")
    off = {(f["platform"], f["pattern"]) for f in saved if not f["enabled"]}
    built = [{"platform": n, "label": d.label, "pattern": p, "enabled": (n, p) not in off}
             for n, d in sorted(core.registry.drivers.items()) for p in d.noise]  # fmt: skip
    keys = {(b["platform"], b["pattern"]) for b in built}
    return {"builtin": built, "custom": [f for f in saved if (f["platform"], f["pattern"]) not in keys]}


@router.post("/filters")
def filter_save(body: FilterIn, user: Operator, core: C):
    """Adds a filter, or switches a built-in one on or off."""
    if body.platform:
        check_refs(core, None, None, body.platform)
    try:
        p = compile_re(body.pattern)
        if any(p.search(s, timeout=RE_TIMEOUT) for s in ("", "interface GigabitEthernet0/1", " ip address 10.0.0.1 255.255.255.0")):
            raise HTTPException(422, "That pattern would hide ordinary config lines, so real changes would be missed.")
    except DriverError as exc:
        raise HTTPException(422, str(exc)) from None
    core.db.run("INSERT INTO filters(platform,pattern,note,enabled) VALUES(?,?,?,?) ON CONFLICT(platform,pattern) DO UPDATE SET note=excluded.note, "
                "enabled=excluded.enabled", body.platform, body.pattern, body.note, int(body.enabled))  # fmt: skip
    core.db.audit(user["username"], "filter.save", body.pattern, ip=user["ip"], detail={"platform": body.platform or "all", "enabled": body.enabled})
    return {"ok": True}


@router.delete("/filters/{fid}")
def filter_delete(fid: int, user: Operator, core: C):
    if not core.db.run("DELETE FROM filters WHERE id=?", fid):
        raise not_found("Filter")
    core.db.audit(user["username"], "filter.delete", str(fid), ip=user["ip"])
    return {"ok": True}


@router.get("/hostkeys")
def hostkeys(user: Operator, core: C):
    return core.db.all("""SELECT k.id, k.host, k.port, k.algorithm, k.fingerprint, k.first_seen, k.new_algorithm, k.new_fingerprint, k.new_seen,
        d.name device, d.id device_id FROM host_keys k LEFT JOIN devices d ON d.host=k.host AND d.port=k.port
        ORDER BY k.new_fingerprint IS NULL, d.name""")


@router.post("/hostkeys/{kid}/accept")
def hostkey_accept(kid: int, user: Admin, core: C, fingerprint: Annotated[str, Body(embed=True)]):
    with core.db.tx():
        k = core.db.one("SELECT * FROM host_keys WHERE id=?", kid)
        if not k:
            raise not_found("Host key")
        if not k["new_fingerprint"] or k["new_fingerprint"] != fingerprint:
            raise HTTPException(409, "The device's key has changed again since this page loaded. Reload and compare it once more.")
        core.db.update("host_keys", kid, algorithm=k["new_algorithm"], fingerprint=k["new_fingerprint"], public_key=k["new_key"], first_seen=time.time(),
                       new_algorithm=None, new_fingerprint=None, new_key=None, new_seen=None)  # fmt: skip
    core.db.audit(user["username"], "hostkey.accept", f"{k['host']}:{k['port']}", ip=user["ip"], detail={"old": k["fingerprint"], "new": fingerprint})
    return {"ok": True}


@router.delete("/hostkeys/{kid}")
def hostkey_delete(kid: int, user: Admin, core: C):
    k = core.db.one("SELECT * FROM host_keys WHERE id=?", kid)
    if not k:
        raise not_found("Host key")
    core.db.run("DELETE FROM host_keys WHERE id=?", kid)
    core.db.audit(user["username"], "hostkey.forget", f"{k['host']}:{k['port']}", ip=user["ip"], detail={"old": k["fingerprint"]})
    return {"ok": True}


@router.get("/drivers")
def drivers(user: Operator, core: C):
    return {"drivers": [d.public() for d in sorted(core.registry.drivers.values(), key=lambda d: d.label)], "problems": core.registry.problems,
            "folder": str(core.registry.user_dir)}  # fmt: skip


@router.post("/drivers/reload")
def drivers_reload(user: Admin, core: C):
    problems = core.reload_drivers()
    core.db.audit(user["username"], "drivers.reload", ip=user["ip"])
    return {"problems": problems, "count": len(core.registry.drivers)}


# -- audit and terminal ------------------------------------------------------------------------


def audit_rows(core: Core, q: str, device_id: int | None, action: str, limit: int, offset: int) -> tuple[list[dict], int]:
    like = f"%{q}%"
    where = "WHERE (?='' OR username LIKE ? OR action LIKE ? OR target LIKE ? OR detail LIKE ?) AND (? IS NULL OR device_id=?) AND (?='' OR action LIKE ?)"
    args = [q, like, like, like, like, device_id, device_id, action, action + "%"]
    return (core.db.all(f"SELECT * FROM audit {where} ORDER BY id DESC LIMIT ? OFFSET ?", *args, limit, offset),
            core.db.val(f"SELECT COUNT(*) FROM audit {where}", *args))  # fmt: skip


@router.get("/audit")
def audit(user: Operator, core: C, q: FilterQ = "", device_id: int | None = None, action: str = "", limit: Annotated[int, Query(ge=1, le=500)] = 100,
          offset: Annotated[int, Query(ge=0)] = 0):  # fmt: skip
    rows, total = audit_rows(core, q, device_id, action, limit, offset)
    return {"items": rows, "total": total}


@router.get("/export/audit.csv")
def audit_csv(user: Admin, core: C, q: FilterQ = "", action: str = ""):
    rows, _ = audit_rows(core, q, None, action, 1_000_000, 0)
    return to_csv(["time", "user", "address", "action", "target", "job", "detail"],
                  [[time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(r["ts"])), r["username"], r["ip"], r["action"], r["target"], r["job_id"], r["detail"]]
                   for r in rows], "patina-audit.csv")  # fmt: skip


@router.get("/terminals")
def terminals(user: Operator, core: C):
    own = "" if user["role"] == "admin" else "WHERE username=?"
    return core.db.all("SELECT id, username, device_id, device_name, started_at, ended_at, log IS NOT NULL has_log FROM terminals "
                       f"{own} ORDER BY id DESC LIMIT 200", *([] if not own else [user["username"]]))  # fmt: skip


@router.get("/terminals/{tid}/log")
def terminal_log(tid: int, user: Operator, core: C):
    r = core.db.one("SELECT * FROM terminals WHERE id=?", tid)
    if not r or (user["role"] != "admin" and r["username"] != user["username"]) or not r["log"]:
        raise not_found("Session log")
    text = core.vault.unseal_text(r["log"], "terminal")
    plat = core.db.val("SELECT platform FROM devices WHERE id=?", r["device_id"])
    core.db.audit(user["username"], "terminal.log_viewed", r["device_name"], ip=user["ip"], device_id=r["device_id"])
    return {"text": core.mask(plat or "generic", text), **{k: r[k] for k in ("username", "device_name", "started_at", "ended_at")}}


@router.websocket("/terminal/{did}")
async def terminal_ws(ws: WebSocket, did: int):
    core: Core = ws.app.state.core
    user = find_user(core, ws.cookies.get(COOKIE))
    await ws.accept()
    if not user or LEVEL[user["role"]] < 1:
        await ws.send_text(json.dumps({"t": "error", "message": "The terminal needs the operator role."}))
        await ws.close(4403)
        return
    await terminal.bridge(ws, core, did, user, client_ip(ws))
    try:
        await ws.close()
    except (RuntimeError, WebSocketDisconnect):  # The browser left first.
        pass


# -- discovery ---------------------------------------------------------------------------------


class ScanIn(BaseModel):
    ranges: str = Field(min_length=1, max_length=20000)
    ports: list[int] = Field([22], min_length=1, max_length=5)
    credential_id: int | None = None
    allow_legacy: bool = False


@router.post("/discovery")
async def discovery_start(body: ScanIn, user: Admin, core: C, request: Request):
    try:
        hosts = discovery.parse_ranges(body.ranges)
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from None
    if any(not 1 <= p <= 65535 for p in body.ports):
        raise HTTPException(422, "Ports must be from 1 to 65535.")
    check_refs(core, None, body.credential_id)
    sid = request.app.state.discovery.start(hosts, body.ports, body.credential_id, body.allow_legacy, user["username"])
    core.db.audit(user["username"], "discovery.start", body.ranges[:200], ip=user["ip"], detail={"addresses": len(hosts), "ports": body.ports})
    return {"id": sid, "addresses": len(hosts)}


@router.get("/discovery/{sid}")
def discovery_get(sid: int, user: Admin, request: Request):
    if sid not in request.app.state.discovery.scans:
        raise not_found("Scan")
    return request.app.state.discovery.view(sid)


@router.post("/discovery/{sid}/cancel")
async def discovery_cancel(sid: int, user: Admin, request: Request):
    if sid not in request.app.state.discovery.scans:
        raise not_found("Scan")
    request.app.state.discovery.cancel(sid)
    return {"ok": True}
