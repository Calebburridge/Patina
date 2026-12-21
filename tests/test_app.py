"""Health page and the push-disabled banner."""

from __future__ import annotations

import dataclasses
from pathlib import Path

from fastapi.testclient import TestClient

from app.main import create_app
from app.settings import AppConfig


def test_health_ok(migrated_config: AppConfig) -> None:
    with TestClient(create_app(migrated_config)) as client:
        r = client.get("/health")
    assert r.status_code == 200
    assert r.json() == {"status": "ok", "database": "ok"}


def test_health_reports_database_failure(app_config: AppConfig, tmp_path: Path) -> None:
    # A directory where the DB file should be: SQLite cannot open it.
    bad = tmp_path / "not-a-db"
    bad.mkdir()
    cfg = dataclasses.replace(app_config, db_path=bad)
    with TestClient(create_app(cfg)) as client:
        r = client.get("/health")
    assert r.status_code == 503
    assert r.json()["status"] == "error"


def test_banner_shown_while_push_disabled(migrated_config: AppConfig) -> None:
    # Safety requirement 3: while PUSH_ENABLED is false, the UI says so.
    assert migrated_config.push_enabled is False
    with TestClient(create_app(migrated_config)) as client:
        r = client.get("/")
    assert r.status_code == 200
    assert 'id="push-disabled-banner"' in r.text
    assert "Pushes are disabled" in r.text


def test_banner_hidden_when_push_enabled(migrated_config: AppConfig) -> None:
    cfg = dataclasses.replace(migrated_config, push_enabled=True)
    with TestClient(create_app(cfg)) as client:
        r = client.get("/")
    assert "push-disabled-banner" not in r.text


def test_api_docs_not_exposed(migrated_config: AppConfig) -> None:
    with TestClient(create_app(migrated_config)) as client:
        for path in ("/docs", "/redoc", "/openapi.json"):
            assert client.get(path).status_code == 404


def test_create_app_loads_config_from_env(
    migrated_config: AppConfig,
    monkeypatch,  # type: ignore[no-untyped-def]
) -> None:
    monkeypatch.setenv("PATINA_CONFIG_DIR", str(migrated_config.config_dir))
    monkeypatch.setenv("PATINA_DB_PATH", str(migrated_config.db_path))
    app = create_app()
    assert app.state.config.db_path == migrated_config.db_path
