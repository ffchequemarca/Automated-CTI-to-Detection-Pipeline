"""Module 2 orchestration: GENERATING_RULES -> VALIDATING_RULES -> READY_FOR_REVIEW."""

from __future__ import annotations

import json
import time
from pathlib import Path

import pytest
from conftest import (
    BROKEN_YARA_RULE,
    CORPUS_DIR,
    SIGMA_RULE,
    FakeLLM,
    claim,
    queue_job,
    routing_llm,
    rules_json,
)
from fastapi.testclient import TestClient

from src.core.config import Settings
from src.core.logging import silence_cti_loggers
from src.llm.base import LLMClientError
from src.module1_cti.pipeline import run_module1
from src.module2_rules.pipeline import run_module2
from src.persistence import rules as rules_repo
from src.persistence.db import Database
from src.persistence.jobs import get_job
from src.persistence.volumes import job_rules_dir
from src.web.app import create_app
from src.workers import manager
from src.workers.manager import process_job

REPORT_07 = CORPUS_DIR / "07_adversarial_prompt_injection.txt"
EXTRACTION_07 = json.dumps(
    {
        "ttps": [{"attack_id": "T1059.001", "source_excerpt": "encoded PowerShell stage"}],
        "iocs": [{"ioc_type": "domain", "value": "beacon.adv-test.example"}],
    }
)


def _llm(**overrides: str) -> FakeLLM:
    responses = {
        "extraction": EXTRACTION_07,
        "sigma": rules_json(("PS", ["T1059.001", "T9999"], SIGMA_RULE)),
        "yara": rules_json(("adv_broken", ["T1105"], BROKEN_YARA_RULE)),
        "fix": json.dumps({"content": BROKEN_YARA_RULE}),
    }
    responses.update(overrides)
    return routing_llm(**responses)


def _rules(db: Database, job_id: str) -> list[dict]:
    return [
        dict(r)
        for r in db.execute(
            "SELECT * FROM detection_rules WHERE job_id = ? ORDER BY rule_type", (job_id,)
        )
    ]


def _handoff(db: Database, settings: Settings, job_id: str) -> dict:
    """Run Module 1 only, leaving the job leased in GENERATING_RULES."""
    job = claim(db)
    assert run_module1(db, settings, job, _llm()) == "GENERATING_RULES"
    return job


def test_worker_flow_reaches_ready_for_review_with_valid_and_invalid_rules(
    db: Database, settings: Settings, mini_catalog: Path
) -> None:
    job_id = queue_job(db, settings, REPORT_07, ".txt")
    llm = _llm()

    assert process_job(db, settings, claim(db), llm) == "READY_FOR_REVIEW"

    job = get_job(db, job_id)
    assert job is not None
    assert (job["status"], job["current_stage"], job["progress_pct"]) == (
        "READY_FOR_REVIEW",
        "module3_review",
        90,
    )
    assert job["worker_id"] is None and job["leased_at"] is None

    rules = _rules(db, job_id)
    assert [(r["rule_type"], r["status"]) for r in rules] == [("sigma", "valid"), ("yara", "invalid")]
    yara = rules[1]
    assert yara["retry_count"] == settings.max_rule_retries
    assert json.loads(yara["validation_errors_json"]) == ['yara: line 7: undefined string "$b"']
    for rule in rules:
        path = Path(rule["file_path"])
        assert path.parent == job_rules_dir(settings, job_id) and path.is_file()

    links = {
        (r["rule_type"], r["attack_id"])
        for r in db.execute(
            """
            SELECT d.rule_type, t.attack_id FROM rule_ttp_links l
            JOIN detection_rules d ON d.id = l.rule_id
            JOIN extracted_ttps t ON t.id = l.ttp_id
            WHERE d.job_id = ?
            """,
            (job_id,),
        )
    }
    assert links == {("sigma", "T1059.001"), ("yara", "T1105")}
    assert all(c["model"] == "test-model" for c in llm.calls)


def test_report_without_valid_ttps_produces_zero_rules(
    db: Database, settings: Settings, mini_catalog: Path
) -> None:
    job_id = queue_job(db, settings, CORPUS_DIR / "08_strategic_executive_brief.md", ".md")
    llm = _llm(extraction='{"ttps": [], "iocs": []}')

    assert process_job(db, settings, claim(db), llm) == "READY_FOR_REVIEW"
    assert _rules(db, job_id) == []
    assert not any("writing" in c["messages"][0]["content"] for c in llm.calls)


def test_both_generate_flags_disabled_skip_generation(
    db: Database, settings: Settings, mini_catalog: Path
) -> None:
    job_id = queue_job(db, settings, REPORT_07, ".txt", generate_sigma=False, generate_yara=False)
    llm = _llm()

    assert process_job(db, settings, claim(db), llm) == "READY_FOR_REVIEW"
    assert _rules(db, job_id) == []
    assert not any("writing" in c["messages"][0]["content"] for c in llm.calls)


def test_generate_yara_only(db: Database, settings: Settings, mini_catalog: Path) -> None:
    job_id = queue_job(db, settings, REPORT_07, ".txt", generate_sigma=False)
    assert process_job(db, settings, claim(db), _llm()) == "READY_FOR_REVIEW"
    assert [r["rule_type"] for r in _rules(db, job_id)] == ["yara"]


def test_llm_failure_marks_failed_in_module2_generation(
    db: Database, settings: Settings, mini_catalog: Path, caplog: pytest.LogCaptureFixture
) -> None:
    secret = "ACME-CROWN-JEWELS-SERVER"
    job_id = queue_job(db, settings, f"{secret} stage [T1059.001]".encode(), ".txt")
    job = _handoff(db, settings, job_id)

    failing = FakeLLM(error=LLMClientError("Error de comunicación con NVIDIA API: ReadTimeout"))
    silence_cti_loggers(settings)
    with caplog.at_level("DEBUG"):
        assert run_module2(db, settings, job, failing) == "FAILED"

    stored = get_job(db, job_id)
    assert stored is not None
    assert (stored["status"], stored["current_stage"], stored["progress_pct"]) == (
        "FAILED",
        "module2_generation",
        60,
    )
    assert stored["worker_id"] is None
    assert "NVIDIA" in stored["error_message"]
    assert secret not in stored["error_message"]
    assert secret not in caplog.text
    assert _rules(db, job_id) == []


def test_malformed_generation_json_fails_job(
    db: Database, settings: Settings, mini_catalog: Path
) -> None:
    job_id = queue_job(db, settings, REPORT_07, ".txt")
    job = _handoff(db, settings, job_id)

    assert run_module2(db, settings, job, _llm(sigma="sorry, no JSON")) == "FAILED"
    stored = get_job(db, job_id)
    assert stored is not None
    assert stored["current_stage"] == "module2_generation"
    assert "JSON" in stored["error_message"]


def test_unexpected_error_fails_with_generic_message(
    db: Database, settings: Settings, mini_catalog: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    job_id = queue_job(db, settings, REPORT_07, ".txt")
    job = _handoff(db, settings, job_id)

    def boom(*_args: object, **_kwargs: object) -> None:
        raise KeyError("secret-cti-value")

    monkeypatch.setattr("src.module2_rules.pipeline.finalize_rule", boom)
    assert run_module2(db, settings, job, _llm()) == "FAILED"
    stored = get_job(db, job_id)
    assert stored is not None
    assert stored["current_stage"] == "module2_validation"
    assert stored["error_message"] == "Error interno en Módulo 2 (KeyError)."


def test_lost_lease_writes_no_rules(db: Database, settings: Settings, mini_catalog: Path) -> None:
    job_id = queue_job(db, settings, REPORT_07, ".txt")
    job = _handoff(db, settings, job_id)
    db.execute("UPDATE jobs SET status = 'INTERRUPTED', worker_id = NULL WHERE id = ?", (job_id,))

    assert run_module2(db, settings, job, _llm()) == "INTERRUPTED"

    stored = get_job(db, job_id)
    assert stored is not None and stored["status"] == "INTERRUPTED"
    assert _rules(db, job_id) == []
    rules_dir = job_rules_dir(settings, job_id)
    assert not rules_dir.exists() or list(rules_dir.iterdir()) == []


def test_lease_lost_during_persistence_cleans_files(
    db: Database, settings: Settings, mini_catalog: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    job_id = queue_job(db, settings, REPORT_07, ".txt")
    job = _handoff(db, settings, job_id)

    original = rules_repo.write_rule_file

    def steal_lease(path: Path, content: str) -> None:
        original(path, content)
        db.execute("UPDATE jobs SET worker_id = 'other' WHERE id = ?", (job_id,))

    monkeypatch.setattr(rules_repo, "write_rule_file", steal_lease)
    assert run_module2(db, settings, job, _llm()) == "INTERRUPTED"
    assert _rules(db, job_id) == []
    assert list(job_rules_dir(settings, job_id).iterdir()) == []


def test_worker_manager_runs_module1_and_module2_end_to_end(
    settings: Settings, mini_catalog: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(manager, "CLAIM_POLL_INTERVAL_SEC", 0.05)
    app = create_app(settings, enable_workers=True, llm_factory=lambda _s: _llm())
    with TestClient(app) as client:
        job_id = client.post(
            "/api/v1/jobs",
            files={"file": ("adv.txt", REPORT_07.read_bytes(), "text/plain")},
            data={"generate_yara": "false"},
        ).json()["id"]
        deadline = time.monotonic() + 10
        status = ""
        while time.monotonic() < deadline:
            status = client.get(f"/api/v1/jobs/{job_id}").json()["status"]
            if status in ("READY_FOR_REVIEW", "FAILED"):
                break
            time.sleep(0.05)
        assert status == "READY_FOR_REVIEW"

        assert client.get(f"/api/v1/jobs/{job_id}").json()["rules_count"] == 1
        rules = client.get(f"/api/v1/jobs/{job_id}/rules").json()["rules"]
        assert [(r["rule_type"], r["status"]) for r in rules] == [("sigma", "valid")]

        approved = client.patch(f"/api/v1/jobs/{job_id}/rules/{rules[0]['id']}",
                                json={"content": rules[0]["content"], "status": "approved"})
        assert approved.status_code == 200 and approved.json()["status"] == "approved"
        export = client.post(f"/api/v1/jobs/{job_id}/exports",
                             json={"format": "zip", "only_approved_rules": True})
        assert export.status_code == 202
        export_id = export.json()["id"]

        deadline = time.monotonic() + 10
        artifact: dict[str, object] = {}
        while time.monotonic() < deadline:
            listing = client.get(export.headers["location"]).json()["exports"]
            artifact = next(a for a in listing if a["id"] == export_id)
            if artifact["status"] in ("READY", "FAILED"):
                break
            time.sleep(0.05)
        assert artifact["status"] == "READY"
        job = client.get(f"/api/v1/jobs/{job_id}").json()
        assert (job["status"], job["progress_pct"]) == ("COMPLETED", 100)
        download = client.get(str(artifact["download_url"]))
        assert download.status_code == 200
        assert download.headers["content-type"] == "application/zip"
