"""Shared fixtures for acceptance tests (LLM always simulated, no network)."""

from __future__ import annotations

import json
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from src.core.config import Settings, get_settings
from src.llm.base import LLMClient, LLMClientError
from src.module1_cti.attack_catalog import clear_catalog_cache
from src.persistence.db import init_database, reset_database_singleton
from src.persistence.volumes import ensure_data_dirs
from src.web.app import create_app

REPO_ROOT = Path(__file__).resolve().parent.parent
CORPUS_DIR = REPO_ROOT / "Docs" / "evaluation_corpus"
REAL_CATALOG = REPO_ROOT / "data" / "catalogs" / "enterprise-attack-16.1.json"

MINI_TECHNIQUES = {
    "T1033": ("System Owner/User Discovery", "discovery"),
    "T1059.001": ("PowerShell", "execution"),
    "T1059.003": ("Windows Command Shell", "execution"),
    "T1105": ("Ingress Tool Transfer", "command-and-control"),
    "T1547.001": ("Registry Run Keys / Startup Folder", "persistence"),
}
MINI_TACTICS = {
    "discovery": "Discovery",
    "execution": "Execution",
    "command-and-control": "Command and Control",
    "persistence": "Persistence",
}


def write_mini_catalog(path: Path) -> None:
    objects: list[dict[str, Any]] = [
        {"type": "x-mitre-tactic", "name": name, "x_mitre_shortname": short}
        for short, name in MINI_TACTICS.items()
    ]
    for attack_id, (name, phase) in MINI_TECHNIQUES.items():
        objects.append(
            {
                "type": "attack-pattern",
                "name": name,
                "external_references": [{"source_name": "mitre-attack", "external_id": attack_id}],
                "kill_chain_phases": [{"kill_chain_name": "mitre-attack", "phase_name": phase}],
            }
        )
    objects.append(
        {
            "type": "attack-pattern",
            "name": "Revoked Technique",
            "revoked": True,
            "external_references": [{"source_name": "mitre-attack", "external_id": "T1000"}],
        }
    )
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"type": "bundle", "objects": objects}), encoding="utf-8")


class FakeLLM(LLMClient):
    """Deterministic LLM double returning queued responses (or a callable per call)."""

    def __init__(
        self,
        responses: list[str] | Callable[[list[dict[str, Any]]], str] | None = None,
        error: Exception | None = None,
    ) -> None:
        self._responses = responses if responses is not None else ['{"ttps": [], "iocs": []}']
        self._error = error
        self.calls: list[dict[str, Any]] = []

    def complete(
        self,
        messages: list[dict[str, Any]],
        *,
        model: str | None = None,
        temperature: float | None = None,
        max_tokens: int | None = None,
    ) -> str:
        self.calls.append({"messages": messages, "model": model})
        if self._error is not None:
            raise self._error
        if callable(self._responses):
            return self._responses(messages)
        index = min(len(self.calls) - 1, len(self._responses) - 1)
        return self._responses[index]

    def stream_complete(self, messages: list[dict[str, Any]], **_: Any) -> Iterator[str]:
        raise LLMClientError("streaming not supported in tests")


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


@pytest.fixture()
def mini_catalog(settings: Settings) -> Iterator[Path]:
    path = settings.data_dir / "catalogs" / f"{settings.attack_catalog_version}.json"
    write_mini_catalog(path)
    clear_catalog_cache()
    yield path
    clear_catalog_cache()
