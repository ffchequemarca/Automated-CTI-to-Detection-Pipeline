"""HU-14: a repeated report reuses the local snapshot and does not call the LLM."""

from __future__ import annotations

import hashlib
from typing import Any

from conftest import CORPUS_DIR, FakeLLM, claim, queue_job, review_llm
from fastapi.testclient import TestClient

from src.core.config import Settings
from src.llm.base import LLMClientError
from src.llm.cache import lookup_llm_cache
from src.persistence.cti import get_cti_results
from src.persistence.db import Database
from src.persistence.jobs import get_job
from src.persistence.rules import list_rules
from src.persistence.volumes import job_rules_dir
from src.workers.manager import process_job

REPORT = CORPUS_DIR / "07_adversarial_prompt_injection.txt"


def _signature(db: Database, settings: Settings, job_id: str) -> dict[str, Any]:
    cti = get_cti_results(db, job_id)
    rules = list_rules(db, settings, job_id)
    links = sorted(
        (row["rule_type"], row["attack_id"])
        for row in db.execute(
            """
            SELECT d.rule_type, t.attack_id FROM rule_ttp_links l
            JOIN detection_rules d ON d.id = l.rule_id
            JOIN extracted_ttps t ON t.id = l.ttp_id
            WHERE d.job_id = ?
            """,
            (job_id,),
        )
    )
    return {
        "iocs": [(row["ioc_type"], row["value_defanged"]) for row in cti["iocs"]],
        "ttps": [(row["attack_id"], row["is_valid_attack_id"]) for row in cti["ttps"]],
        "rules": [
            (
                row["rule_type"],
                row["title"],
                row["status"],
                row["content"],
                row["validation_errors"],
                row["retry_count"],
            )
            for row in rules
        ],
        "links": links,
    }


def _queue(
    db: Database, settings: Settings, data: bytes, sha: str, *, llm_model: str = "test-model"
) -> str:
    job_id = queue_job(db, settings, data, ".txt", source_sha256=sha)
    if llm_model != "test-model":
        db.execute("UPDATE jobs SET llm_model = ? WHERE id = ?", (llm_model, job_id))
    return job_id


def test_repeated_report_skips_the_llm_and_reports_cache_hit(
    db: Database, settings: Settings, mini_catalog: object, client: TestClient
) -> None:
    data = REPORT.read_bytes()
    sha = hashlib.sha256(data).hexdigest()
    first_llm = review_llm()
    first = _queue(db, settings, data, sha)

    assert process_job(db, settings, claim(db), first_llm) == "READY_FOR_REVIEW"
    assert first_llm.calls
    assert client.get(f"/api/v1/jobs/{first}").json()["cache_hit"] is False
    original = _signature(db, settings, first)
    db.execute("UPDATE detection_rules SET status = 'approved' WHERE job_id = ?", (first,))

    blocked = FakeLLM(error=LLMClientError("the provider must not be called"))
    second = _queue(db, settings, data, sha)
    assert process_job(db, settings, claim(db), blocked) == "READY_FOR_REVIEW"

    assert blocked.calls == []
    body = client.get(f"/api/v1/jobs/{second}").json()
    assert body["cache_hit"] is True
    assert _signature(db, settings, second) == original
    stored = get_job(db, second)
    assert stored is not None and stored["worker_id"] is None
    written = list(job_rules_dir(settings, second).iterdir())
    assert written and all(path.is_file() for path in written)

    narrowed = queue_job(
        db, settings, data, ".txt", source_sha256=sha, generate_sigma=False
    )
    narrowed_llm = review_llm()
    assert process_job(db, settings, claim(db), narrowed_llm) == "READY_FOR_REVIEW"
    assert narrowed_llm.calls
    narrowed_job = get_job(db, narrowed)
    assert narrowed_job is not None and narrowed_job["cache_hit"] == 0


def test_cache_disabled_calls_the_llm_again(
    db: Database, settings: Settings, mini_catalog: object
) -> None:
    data = REPORT.read_bytes()
    sha = hashlib.sha256(data).hexdigest()
    _queue(db, settings, data, sha)
    assert process_job(db, settings, claim(db), review_llm()) == "READY_FOR_REVIEW"

    disabled = settings.model_copy(update={"llm_cache_enabled": False})
    again = _queue(db, settings, data, sha)
    llm = review_llm()
    assert process_job(db, disabled, claim(db), llm) == "READY_FOR_REVIEW"
    assert llm.calls
    stored = get_job(db, again)
    assert stored is not None and stored["cache_hit"] == 0


def test_different_model_and_failed_run_do_not_hit(
    db: Database, settings: Settings, mini_catalog: object
) -> None:
    data = REPORT.read_bytes()
    sha = hashlib.sha256(data).hexdigest()
    failed = _queue(db, settings, data, sha)
    failing = FakeLLM(error=LLMClientError("ReadTimeout"))
    assert process_job(db, settings, claim(db), failing) == "FAILED"
    assert lookup_llm_cache(db, settings, get_job(db, failed) or {}) is None

    cached_id = _queue(db, settings, data, sha)
    retry_llm = review_llm()
    assert process_job(db, settings, claim(db), retry_llm) == "READY_FOR_REVIEW"
    assert retry_llm.calls
    cached_job = get_job(db, cached_id)
    assert cached_job is not None and cached_job["cache_hit"] == 0
    assert lookup_llm_cache(db, settings, cached_job) is not None

    other = _queue(db, settings, data, sha, llm_model="other-model")
    other_llm = review_llm()
    assert process_job(db, settings, claim(db), other_llm) == "READY_FOR_REVIEW"
    assert other_llm.calls
    other_job = get_job(db, other)
    assert other_job is not None and other_job["cache_hit"] == 0

    other_catalog = settings.model_copy(update={"attack_catalog_version": "enterprise-attack-15.0"})
    assert lookup_llm_cache(db, other_catalog, cached_job) is None
