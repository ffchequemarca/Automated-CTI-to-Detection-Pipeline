"""Module 1 orchestration: QUEUED -> READY_FOR_REVIEW, FAILED handling and lease ownership."""

from __future__ import annotations

import json
import time
import uuid
from pathlib import Path

import pytest
from conftest import CORPUS_DIR, FakeLLM
from fastapi.testclient import TestClient

from src.core.config import Settings
from src.core.logging import silence_cti_loggers
from src.llm.base import LLMClientError
from src.module1_cti.attack_catalog import clear_catalog_cache
from src.module1_cti.pipeline import run_module1
from src.persistence.cti import IocRow, LeaseLostError, replace_cti_results
from src.persistence.db import Database
from src.persistence.jobs import get_job, insert_job
from src.persistence.volumes import save_upload
from src.web.app import create_app
from src.workers import manager
from src.workers.claim import claim_next_job

LLM_07 = json.dumps(
    {
        "ttps": [
            {"attack_id": "T1059.001", "source_excerpt": "encoded PowerShell stage"},
            {"attack_id": "T9999", "technique_name": "Injected"},
        ],
        "iocs": [
            {"ioc_type": "domain", "value": "beacon.adv-test.example"},
            {"ioc_type": "ipv4", "value": "198.51.100.66"},
        ],
    }
)


def _queue_job(db: Database, settings: Settings, source: Path | bytes, ext: str) -> str:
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
    )
    return job_id


def _claim(db: Database) -> dict:
    job = claim_next_job(db, "worker-test")
    assert job is not None
    return job


def test_full_module1_flow_reaches_ready_for_review(
    db: Database, settings: Settings, mini_catalog: Path
) -> None:
    job_id = _queue_job(db, settings, CORPUS_DIR / "07_adversarial_prompt_injection.txt", ".txt")
    llm = FakeLLM([LLM_07])

    assert run_module1(db, settings, _claim(db), llm) == "READY_FOR_REVIEW"

    job = get_job(db, job_id)
    assert job is not None
    assert (job["status"], job["current_stage"], job["progress_pct"]) == (
        "READY_FOR_REVIEW",
        "module3_review",
        90,
    )
    assert job["worker_id"] is None and job["leased_at"] is None
    assert llm.calls[0]["model"] == "test-model"

    ttps = {
        r["attack_id"]: bool(r["is_valid_attack_id"])
        for r in db.execute("SELECT * FROM extracted_ttps WHERE job_id = ?", (job_id,))
    }
    assert ttps["T1059.001"] is True
    assert ttps["T9999"] is False
    iocs = {
        (r["ioc_type"], r["value_raw"])
        for r in db.execute("SELECT * FROM extracted_iocs WHERE job_id = ?", (job_id,))
    }
    assert ("ipv4", "198.51.100.66") in iocs
    assert ("domain", "beacon.adv-test.example") in iocs


def test_long_pdf_calls_llm_once_per_chunk(
    db: Database, settings: Settings, mini_catalog: Path
) -> None:
    _queue_job(db, settings, CORPUS_DIR / "10_cisa_lockbit_chunking.pdf", ".pdf")
    llm = FakeLLM()
    assert run_module1(db, settings, _claim(db), llm) == "READY_FOR_REVIEW"
    assert len(llm.calls) >= 2


def test_llm_failure_marks_job_failed_without_cti(
    db: Database, settings: Settings, mini_catalog: Path, caplog: pytest.LogCaptureFixture
) -> None:
    secret = "ACME-CROWN-JEWELS-SERVER"
    job_id = _queue_job(db, settings, f"{secret} beacon [T1105]".encode(), ".txt")
    llm = FakeLLM(error=LLMClientError("Error de comunicación con NVIDIA API: ConnectTimeout"))

    silence_cti_loggers(settings)
    with caplog.at_level("DEBUG"):
        assert run_module1(db, settings, _claim(db), llm) == "FAILED"

    job = get_job(db, job_id)
    assert job is not None
    assert job["status"] == "FAILED"
    assert job["current_stage"] == "module1_extraction"
    assert job["worker_id"] is None
    assert "NVIDIA" in job["error_message"]
    assert secret not in job["error_message"]
    assert secret not in caplog.text


def test_unparseable_report_fails_in_ingestion(
    db: Database, settings: Settings, mini_catalog: Path
) -> None:
    job_id = _queue_job(db, settings, b"%PDF-broken", ".pdf")
    assert run_module1(db, settings, _claim(db), FakeLLM()) == "FAILED"
    job = get_job(db, job_id)
    assert job is not None
    assert job["current_stage"] == "module1_ingestion"
    assert job["progress_pct"] == 15


def test_missing_catalog_fails_job(db: Database, settings: Settings) -> None:
    clear_catalog_cache()
    job_id = _queue_job(db, settings, b"text [T1105]", ".txt")
    assert run_module1(db, settings, _claim(db), FakeLLM()) == "FAILED"
    job = get_job(db, job_id)
    assert job is not None
    assert "ATT&CK" in job["error_message"]


def test_unexpected_error_fails_with_generic_message(
    db: Database, settings: Settings, mini_catalog: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def boom(*_args: object, **_kwargs: object) -> None:
        raise KeyError("secret-cti-value")

    monkeypatch.setattr("src.module1_cti.pipeline.extract_iocs", boom)
    job_id = _queue_job(db, settings, b"text", ".txt")
    assert run_module1(db, settings, _claim(db), FakeLLM()) == "FAILED"
    job = get_job(db, job_id)
    assert job is not None
    assert job["error_message"] == "Error interno en Módulo 1 (KeyError)."


def test_lost_lease_stops_processing_without_overwriting(
    db: Database, settings: Settings, mini_catalog: Path
) -> None:
    job_id = _queue_job(db, settings, b"text [T1105]", ".txt")
    job = _claim(db)
    db.execute(
        "UPDATE jobs SET status = 'INTERRUPTED', worker_id = NULL WHERE id = ?", (job_id,)
    )
    assert run_module1(db, settings, job, FakeLLM()) == "INTERRUPTED"
    stored = get_job(db, job_id)
    assert stored is not None
    assert stored["status"] == "INTERRUPTED"
    with pytest.raises(LeaseLostError):
        replace_cti_results(db, job_id, "worker-test", [IocRow("md5", "a" * 32, "a" * 32)], [])


def test_worker_manager_processes_posted_job_end_to_end(
    settings: Settings, mini_catalog: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(manager, "CLAIM_POLL_INTERVAL_SEC", 0.05)
    app = create_app(settings, enable_workers=True, llm_factory=lambda _s: FakeLLM([LLM_07]))
    data = (CORPUS_DIR / "07_adversarial_prompt_injection.txt").read_bytes()
    with TestClient(app) as client:
        job_id = client.post(
            "/api/v1/jobs", files={"file": ("adv.txt", data, "text/plain")}
        ).json()["id"]
        deadline = time.monotonic() + 10
        status = ""
        while time.monotonic() < deadline:
            status = client.get(f"/api/v1/jobs/{job_id}").json()["status"]
            if status == "READY_FOR_REVIEW":
                break
            time.sleep(0.05)
        assert status == "READY_FOR_REVIEW"

        detail = client.get(f"/api/v1/jobs/{job_id}").json()
        assert detail["ttps_count"] >= 4
        assert detail["iocs_count"] == 2
        cti = client.get(f"/api/v1/jobs/{job_id}/cti")
        assert cti.status_code == 200
        assert {t["attack_id"] for t in cti.json()["ttps"]} >= {"T1059.001", "T9999"}
