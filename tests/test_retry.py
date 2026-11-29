"""POST /api/v1/jobs/{jobId}/retry (HU-11, RF-016, QA-31)."""

from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

from conftest import CORPUS_DIR, queue_job, review_job
from fastapi.testclient import TestClient

from src.core.config import Settings
from src.persistence.db import Database
from src.persistence.jobs import get_job
from src.persistence.volumes import job_rules_dir
from src.workers.claim import claim_next_job, recover_expired_leases

REPORT = CORPUS_DIR / "07_adversarial_prompt_injection.txt"


def _attempts(db: Database, job_id: str) -> list[tuple[int, str, str | None]]:
    return [
        (row["attempt_number"], row["final_status"], row["error_message"])
        for row in db.execute(
            "SELECT * FROM job_attempts WHERE job_id = ? ORDER BY attempt_number", (job_id,)
        )
    ]


def _add_ioc(db: Database, job_id: str, value: str) -> None:
    with db.immediate_transaction() as conn:
        conn.execute(
            "INSERT INTO extracted_iocs (id, job_id, ioc_type, value_raw, value_defanged) "
            "VALUES (?, ?, 'domain', ?, ?)",
            (str(uuid.uuid4()), job_id, value, value.replace(".", "[.]")),
        )


def _fail(db: Database, job_id: str, message: str = "LLM timeout") -> None:
    with db.immediate_transaction() as conn:
        conn.execute(
            "UPDATE jobs SET status = 'FAILED', current_stage = 'module1_extraction', "
            "progress_pct = 35, error_message = ?, worker_id = NULL, leased_at = NULL "
            "WHERE id = ?",
            (message, job_id),
        )


# BDD (HU-11): Limpieza de filas parciales al reintentar un trabajo fallido
def test_retry_failed_job_cleans_partial_iocs_and_requeues(
    client: TestClient, db: Database, settings: Settings
) -> None:
    job_id = queue_job(db, settings, REPORT, ".txt")
    _fail(db, job_id)
    _add_ioc(db, job_id, "evil.example")
    _add_ioc(db, job_id, "bad.example")
    upload = Path(get_job(db, job_id)["source_path"])

    response = client.post(f"/api/v1/jobs/{job_id}/retry")

    assert response.status_code == 202
    assert response.headers["location"] == f"/api/v1/jobs/{job_id}"
    body = response.json()
    assert (body["status"], body["current_stage"], body["progress_pct"]) == ("QUEUED", "queue", 0)
    assert body["attempt_count"] == 2
    assert _attempts(db, job_id) == [(1, "FAILED", "LLM timeout")]
    assert db.execute(
        "SELECT COUNT(*) FROM extracted_iocs WHERE job_id = ?", (job_id,)
    ).fetchone()[0] == 0
    job = get_job(db, job_id)
    assert job["error_message"] is None and job["worker_id"] is None
    assert upload.is_file()
    assert client.get(f"/api/v1/jobs/{job_id}").json()["error_message"] is None


def test_retried_job_is_claimable_again(
    client: TestClient, db: Database, settings: Settings
) -> None:
    job_id = queue_job(db, settings, REPORT, ".txt")
    _fail(db, job_id)

    client.post(f"/api/v1/jobs/{job_id}/retry")

    claimed = claim_next_job(db, "worker-retry")
    assert claimed is not None and claimed["id"] == job_id


def test_retry_removes_rules_and_rule_files(
    client: TestClient, db: Database, settings: Settings, mini_catalog: Path
) -> None:
    job_id = review_job(db, settings)
    rules_dir = job_rules_dir(settings, job_id)
    assert any(rules_dir.iterdir())
    _fail(db, job_id, "manual failure")

    assert client.post(f"/api/v1/jobs/{job_id}/retry").status_code == 202

    for table in ("detection_rules", "extracted_ttps", "extracted_iocs"):
        count = db.execute(f"SELECT COUNT(*) FROM {table} WHERE job_id = ?",  # nosec B608
                           (job_id,)).fetchone()[0]
        assert count == 0, table
    assert not rules_dir.exists()


def test_interrupted_by_lease_is_archived_once(
    client: TestClient, db: Database, settings: Settings
) -> None:
    stale = datetime.now(timezone.utc) - timedelta(seconds=settings.worker_lease_timeout_sec + 5)
    job_id = queue_job(db, settings, REPORT, ".txt", status="EXTRACTING_CTI",
                       current_stage="module1_extraction", worker_id="worker-dead",
                       leased_at=stale.strftime("%Y-%m-%d %H:%M:%S"))
    recover_expired_leases(db, settings)
    assert get_job(db, job_id)["status"] == "INTERRUPTED"

    response = client.post(f"/api/v1/jobs/{job_id}/retry")

    assert response.status_code == 202 and response.json()["attempt_count"] == 2
    assert [(n, s) for n, s, _ in _attempts(db, job_id)] == [(1, "INTERRUPTED")]

    _fail(db, job_id, "second failure")
    assert client.post(f"/api/v1/jobs/{job_id}/retry").json()["attempt_count"] == 3
    assert [(n, s) for n, s, _ in _attempts(db, job_id)] == [(1, "INTERRUPTED"), (2, "FAILED")]
    assert _attempts(db, job_id)[1][2] == "second failure"


def test_retry_non_failed_job_is_409(client: TestClient, db: Database, settings: Settings) -> None:
    job_id = queue_job(db, settings, REPORT, ".txt", status="READY_FOR_REVIEW",
                       current_stage="module3_review", progress_pct=90)

    response = client.post(f"/api/v1/jobs/{job_id}/retry")

    assert response.status_code == 409
    assert response.json()["type"] == "urn:cti-pipeline:error:job-not-retryable"
    assert get_job(db, job_id)["status"] == "READY_FOR_REVIEW"
    assert _attempts(db, job_id) == []


def test_retry_unknown_job_is_404(client: TestClient) -> None:
    for job_id in (str(uuid.uuid4()), "not-a-uuid"):
        response = client.post(f"/api/v1/jobs/{job_id}/retry")
        assert response.status_code == 404
        assert response.json()["type"] == "urn:cti-pipeline:error:job-not-found"
