"""Builds the web application and applies the rules that protect it."""

from __future__ import annotations

import contextlib
import logging
from pathlib import Path
from urllib.parse import urlsplit

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles

from .alerts import Alerts
from .api import Throttle, router
from .core import Core
from .discovery import Discovery
from .driver import DriverError
from .errors import PatinaError
from .jobs import JobEngine
from .scheduler import Scheduler
from .updates import Updater

log = logging.getLogger("patina")
WEB = Path(__file__).parent / "web"
# Windows keeps file types in the registry, where other programs change them. A script served as text/plain is refused
# by the browser, and the page stays blank. So Patina never asks the system.
TYPES = {".js": "text/javascript", ".mjs": "text/javascript", ".css": "text/css", ".html": "text/html", ".svg": "image/svg+xml",
         ".woff2": "font/woff2"}  # fmt: skip
CSP = ("default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; "
       "connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")  # fmt: skip


class Guard:
    """Rejects requests for unknown host names (DNS rebinding) and requests started by other sites."""

    def __init__(self, app, allowed_hosts: set[str] | None):
        self.app, self.allowed = app, allowed_hosts

    async def __call__(self, scope, receive, send):
        if scope["type"] not in ("http", "websocket"):
            return await self.app(scope, receive, send)
        headers = {k.decode().lower(): v.decode("latin-1") for k, v in scope["headers"]}
        host = headers.get("host", "")
        name = urlsplit("//" + host).hostname or ""
        problem = ""
        if self.allowed is not None and name not in self.allowed:
            problem = (f"Patina does not answer to the name '{name[:80]}'. Start it with --allow-host if this is the right address.")
        origin = headers.get("origin")
        writes = scope["type"] == "websocket" or scope["method"] not in ("GET", "HEAD", "OPTIONS")
        if writes and not problem:
            if origin and urlsplit(origin).netloc != host:
                problem = "Blocked: this request came from another site."
            elif scope["type"] == "http" and scope["path"].startswith("/api") and headers.get("x-patina") != "1":
                problem = "Blocked: the X-Patina header is missing."
            elif scope["type"] == "websocket" and not origin:
                problem = "Blocked: no origin."
        if problem:
            if scope["type"] == "websocket":
                await receive()
                return await send({"type": "websocket.close", "code": 4403})
            return await JSONResponse({"detail": problem}, 403)(scope, receive, send)

        async def add_headers(message):
            if message["type"] == "http.response.start":
                h = message["headers"] = list(message.get("headers", []))
                extra = {"content-security-policy": CSP, "x-content-type-options": "nosniff", "x-frame-options": "DENY",
                         "referrer-policy": "no-referrer"}  # fmt: skip
                extra["cache-control"] = "no-store" if scope["path"].startswith("/api") else "no-cache"
                have = {k.lower() for k, _ in h}
                h += [(k.encode(), v.encode()) for k, v in extra.items() if k.encode() not in have]
                if scope.get("scheme") == "https":
                    h.append((b"strict-transport-security", b"max-age=31536000"))
            await send(message)

        await self.app(scope, receive, add_headers if scope["type"] == "http" else send)


class Web(StaticFiles):
    def file_response(self, full_path, *args, **kw):
        r = super().file_response(full_path, *args, **kw)
        kind = TYPES.get(Path(full_path).suffix.lower())
        if kind and "content-type" in r.headers:
            r.headers["content-type"] = kind if kind.startswith(("font", "image")) else f"{kind}; charset=utf-8"
        return r


def create_app(core: Core, *, setup_code: str = "", allowed_hosts: set[str] | None = None, on_start=None) -> FastAPI:
    @contextlib.asynccontextmanager
    async def lifespan(app: FastAPI):
        n = app.state.jobs.recover()
        if n:
            log.warning("%d job(s) were interrupted when Patina last stopped", n)
        await app.state.scheduler.start()
        if on_start:
            await on_start(app)
        yield
        app.state.updates.stop()
        await app.state.scheduler.stop()
        await app.state.jobs.shutdown()
        core.db.close()

    app = FastAPI(title="Patina", lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)
    app.state.core = core
    app.state.alerts = Alerts(core)
    app.state.jobs = JobEngine(core, app.state.alerts)
    app.state.scheduler = Scheduler(core, app.state.jobs)
    app.state.discovery = Discovery(core)
    app.state.updates = Updater(core, app.state.jobs)
    app.state.throttle = Throttle()
    app.state.setup_code = setup_code

    @app.exception_handler(RequestValidationError)
    async def invalid(request: Request, exc: RequestValidationError):
        # The default handler echoes the input back, which could include a password.
        parts = []
        for e in exc.errors()[:5]:
            where = [str(x) for x in e["loc"] if x not in ("body", "query", "path")]
            parts.append(f"{' '.join(where).replace('_', ' ').capitalize() or 'Request'}: {e['msg'].removeprefix('Value error, ')}")
        return JSONResponse({"detail": ". ".join(parts)}, 422)

    @app.exception_handler(PatinaError)
    @app.exception_handler(DriverError)
    async def known(request: Request, exc: Exception):
        return JSONResponse({"detail": str(exc)}, 422)

    @app.exception_handler(KeyError)
    async def missing(request: Request, exc: KeyError):
        return JSONResponse({"detail": str(exc.args[0]) if exc.args and " " in str(exc.args[0]) else "Not found."}, 404)

    app.include_router(router)
    app.mount("/", Web(directory=WEB, html=True), name="web")
    app.add_middleware(Guard, allowed_hosts=allowed_hosts)
    return app
