"""HU-03: atomic claim BEGIN IMMEDIATE + lease → INTERRUPTED (QA-19 / QA-50)."""

from __future__ import annotations

import threading
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone

from src.core.config import Settings
from src.persistence.db import Database
from src.persistence.jobs import get_job, insert_job
from src.workers.claim import claim_next_job, recover_expired_leases


def test_atomic_claim_exactly_one_winner(db: Database) -> None:
    insert_job(db, job_id="job-queued-1", status="QUEUED", current_stage="queue")

    results: list[dict | None] = [None, None]
    barrier = threading.Barrier(2)

    def attempt(idx: int, worker_id: str) -> None:
        barrier.wait(timeout=5)
        results[idx] = claim_next_job(db, worker_id)

    with ThreadPoolExecutor(max_workers=2) as pool:
        f1 = pool.submit(attempt, 0, "worker-a")
        f2 = pool.submit(attempt, 1, "worker-b")
        f1.result(timeout=10)
        f2.result(timeout=10)

    winners = [r for r in results if r is not None]
    losers = [r for r in results if r is None]
    assert len(winners) == 1
    assert len(losers) == 1
    assert winners[0]["id"] == "job-queued-1"
    assert winners[0]["status"] == "INGESTING"
    assert winners[0]["worker_id"] in ("worker-a", "worker-b")
    assert winners[0]["leased_at"] is not None

    job = get_job(db, "job-queued-1")
    assert job is not None
    assert job["status"] == "INGESTING"


def test_lease_expiry_marks_interrupted(db: Database, settings: Settings) -> None:
    stale = (datetime.now(timezone.utc) - timedelta(seconds=settings.worker_lease_timeout_sec + 10))
    stale_str = stale.strftime("%Y-%m-%d %H:%M:%S")
    insert_job(
        db,
        job_id="job-stale",
        status="INGESTING",
        current_stage="module1_ingestion",
        progress_pct=15,
        worker_id="worker-dead",
        leased_at=stale_str,
        attempt_count=0,
    )

    recovered = recover_expired_leases(db, settings)
    assert recovered >= 1

    job = get_job(db, "job-stale")
    assert job is not None
    assert job["status"] == "INTERRUPTED"
    assert job["worker_id"] is None
    assert job["leased_at"] is None
    assert job["attempt_count"] == 0

    attempts = db.execute(
        "SELECT * FROM job_attempts WHERE job_id = ?",
        ("job-stale",),
    ).fetchall()
    assert [(a["attempt_number"], a["final_status"]) for a in attempts] == [(1, "INTERRUPTED")]


def test_lease_expiry_archives_current_attempt_without_incrementing(
    db: Database, settings: Settings
) -> None:
    stale = (datetime.now(timezone.utc) - timedelta(seconds=settings.worker_lease_timeout_sec + 10))
    insert_job(
        db,
        job_id="job-second-attempt",
        status="EXTRACTING_CTI",
        current_stage="module1_extraction",
        worker_id="worker-dead",
        leased_at=stale.strftime("%Y-%m-%d %H:%M:%S"),
        attempt_count=2,
    )

    recover_expired_leases(db, settings)

    job = get_job(db, "job-second-attempt")
    assert job is not None and job["attempt_count"] == 2
    numbers = [a["attempt_number"] for a in db.execute(
        "SELECT attempt_number FROM job_attempts WHERE job_id = ?", ("job-second-attempt",)
    )]
    assert numbers == [2]


def test_fresh_lease_not_interrupted(db: Database, settings: Settings) -> None:
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
    insert_job(
        db,
        job_id="job-fresh",
        status="INGESTING",
        current_stage="module1_ingestion",
        worker_id="worker-alive",
        leased_at=now,
    )
    recovered = recover_expired_leases(db, settings)
    job = get_job(db, "job-fresh")
    assert job is not None
    assert job["status"] == "INGESTING"
    # recovered may be 0; ensure this job untouched
    assert job["worker_id"] == "worker-alive"
    assert recovered == 0 or get_job(db, "job-fresh")["status"] == "INGESTING"
