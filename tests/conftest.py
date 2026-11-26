"""Shared fixtures for Sprint 1 acceptance tests."""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from src.core.config import Settings, get_settings
from src.persistence.db import init_database, reset_database_singleton
from src.persistence.volumes import ensure_data_dirs
from src.web.app import create_app


@pytest.fixture()
def tmp_data_dir(tmp_path: Path) -> Path:
    data = tmp_path / "data"
    data.mkdir()
    return data


@pytest.fixture()
def settings(tmp_data_dir: Path, monkeypatch: pytest.MonkeyPatch) -> Settings:
    get_settings.cache_clear()
    reset_database_singleton()
    monkeypatch.setenv("DATA_DIR", str(tmp_data_dir))
    monkeypatch.setenv("APP_HOST", "127.0.0.1")
    monkeypatch.setenv("APP_PORT", "8000")
    monkeypatch.setenv("LLM_MODE", "external")
    monkeypatch.setenv("LLM_PROVIDER", "nvidia")
    monkeypatch.setenv("MAX_WORKERS", "2")
    monkeypatch.setenv("WORKER_LEASE_TIMEOUT_SEC", "300")
    monkeypatch.setenv("DATA_RETENTION_DAYS", "30")
    monkeypatch.setenv("ENABLE_PDF_EXPORT", "false")
    monkeypatch.setenv("ATTACK_CATALOG_VERSION", "enterprise-attack-16.1")
    monkeypatch.setenv("LOG_LEVEL", "WARNING")
    get_settings.cache_clear()
    s = Settings()
    ensure_data_dirs(s)
    init_database(s)
    return s


@pytest.fixture()
def client(settings: Settings) -> TestClient:
    app = create_app(settings, enable_workers=False)
    with TestClient(app) as tc:
        yield tc
    reset_database_singleton()
    get_settings.cache_clear()


@pytest.fixture()
def db(settings: Settings):
    return init_database(settings)
