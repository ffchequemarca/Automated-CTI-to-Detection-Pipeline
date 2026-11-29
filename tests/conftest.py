"""Shared fixtures for acceptance tests (LLM always simulated, no network)."""

from __future__ import annotations

import json
import uuid
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from src.core.config import Settings, get_settings
from src.llm.base import LLMClient, LLMClientError
from src.module1_cti.attack_catalog import clear_catalog_cache
from src.persistence.db import Database, init_database, reset_database_singleton
from src.persistence.jobs import insert_job
from src.persistence.volumes import ensure_data_dirs, save_upload
from src.web.app import create_app
from src.workers.claim import claim_next_job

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


SIGMA_RULE = r"""title: Encoded PowerShell Download Cradle
id: llm-provided-id
status: stable
description: Detects encoded PowerShell not launched from Explorer.
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    Image|endswith: '\powershell.exe'
    CommandLine|contains: ' -enc '
  filter:
    ParentImage|endswith: '\explorer.exe'
  condition: selection and not filter
falsepositives:
  - Administrative scripts
level: high
tags:
  - attack.execution
  - attack.t1059.001
"""

YARA_RULE = """rule adv_beacon_loader
{
    meta:
        description = "Loader strings from report"
        attack = "T1105"
    strings:
        $a = "beacon.adv-test.example" ascii wide
        $b = "stage2_loader.dll" ascii
    condition:
        any of them
}
"""

BROKEN_YARA_RULE = """rule adv_broken
{
    strings:
        $a = "stage2_loader.dll"
    condition:
        $a and $b
}
"""


def rules_json(*rules: tuple[str, list[str], str]) -> str:
    """LLM generation response from (title, source_attack_ids, content) tuples."""
    return json.dumps(
        {"rules": [{"title": t, "source_attack_ids": ids, "content": c} for t, ids, c in rules]}
    )


def routing_llm(
    *,
    extraction: str = '{"ttps": [], "iocs": []}',
    sigma: str = '{"rules": []}',
    yara: str = '{"rules": []}',
    fix: str | list[str] = '{"content": ""}',
    error: Exception | None = None,
) -> FakeLLM:
    """FakeLLM that answers by prompt kind: CTI extraction, Sigma/YARA generation or fix."""
    fixes = [fix] if isinstance(fix, str) else list(fix)

    def respond(messages: list[dict[str, Any]]) -> str:
        system = messages[0]["content"]
        if "writing Sigma rules" in system:
            return sigma
        if "writing YARA rules" in system:
            return yara
        if "You fix syntax errors" in system:
            return fixes.pop(0) if len(fixes) > 1 else fixes[0]
        return extraction

    return FakeLLM(respond, error=error)


def queue_job(
    db: Database, settings: Settings, source: Path | bytes, ext: str, **job_fields: Any
) -> str:
    """Store an upload and insert a QUEUED job for it; returns the job id."""
    job_id = str(uuid.uuid4())
    data = source if isinstance(source, bytes) else source.read_bytes()
    path = save_upload(settings, job_id, data, ext)
    insert_job(
        db,
        job_id=job_id,
        source_filename=f"report{ext}",
        source_path=str(path),
        llm_model="test-model",
        attempt_count=1,
        **job_fields,
    )
    return job_id


def claim(db: Database, worker_id: str = "worker-test") -> dict[str, Any]:
    job = claim_next_job(db, worker_id)
    assert job is not None
    return job


REVIEW_EXTRACTION = json.dumps(
    {
        "ttps": [
            {"attack_id": "T1059.001", "source_excerpt": "encoded PowerShell stage"},
            {"attack_id": "T1105", "source_excerpt": "downloads stage2_loader.dll"},
            {"attack_id": "T9999", "source_excerpt": "made-up technique"},
        ],
        "iocs": [{"ioc_type": "domain", "value": "beacon.adv-test.example"}],
    }
)


def review_llm(**overrides: Any) -> FakeLLM:
    """Simulated LLM yielding one valid Sigma rule and one invalid YARA rule."""
    responses: dict[str, Any] = {
        "extraction": REVIEW_EXTRACTION,
        "sigma": rules_json(("Encoded PowerShell", ["T1059.001"], SIGMA_RULE)),
        "yara": rules_json(("adv_broken", ["T1105"], BROKEN_YARA_RULE)),
        "fix": json.dumps({"content": BROKEN_YARA_RULE}),
    }
    responses.update(overrides)
    return routing_llm(**responses)


def review_job(db: Database, settings: Settings, llm: LLMClient | None = None, **fields: Any) -> str:
    """Run the analysis worker on a fresh job until READY_FOR_REVIEW; returns the job id."""
    from src.workers.manager import process_job

    job_id = queue_job(db, settings, CORPUS_DIR / "07_adversarial_prompt_injection.txt", ".txt",
                       **fields)
    assert process_job(db, settings, claim(db), llm or review_llm()) == "READY_FOR_REVIEW"
    return job_id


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
