"""FastAPI application factory."""

from __future__ import annotations

import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.templating import Jinja2Templates
from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError

from app.audit import AuditLog, SyslogSender
from app.db import make_engine, make_session_factory
from app.settings import AppConfig, load_config

log = logging.getLogger(__name__)

TEMPLATE_DIR = Path(__file__).parent / "templates"


def create_app(config: AppConfig | None = None) -> FastAPI:
    """Build the app. Without a config, loads it now; a bad config raises SettingsError."""
    config = config or load_config()
    engine = make_engine(config.db_path)
    session_factory = make_session_factory(engine)
    syslog = config.settings.syslog
    audit = AuditLog(session_factory, SyslogSender(syslog.host, syslog.port, syslog.protocol))

    templates = Jinja2Templates(directory=TEMPLATE_DIR)
    # Safety requirement 3: every page shows a banner while pushes are disabled.
    templates.env.globals["push_enabled"] = config.push_enabled

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        yield
        engine.dispose()

    app = FastAPI(
        title="Patina", docs_url=None, redoc_url=None, openapi_url=None, lifespan=lifespan
    )
    app.state.config = config
    app.state.engine = engine
    app.state.session_factory = session_factory
    app.state.audit = audit

    @app.get("/health", include_in_schema=False)
    def health() -> JSONResponse:
        try:
            with engine.connect() as conn:
                conn.execute(text("SELECT 1"))
        except SQLAlchemyError as exc:
            log.error("health check: database unavailable (%s)", exc.__class__.__name__)
            return JSONResponse({"status": "error", "database": "unavailable"}, status_code=503)
        return JSONResponse({"status": "ok", "database": "ok"})

    @app.get("/", response_class=HTMLResponse, include_in_schema=False)
    def index(request: Request) -> HTMLResponse:
        return templates.TemplateResponse(request, "index.html", {})

    return app
