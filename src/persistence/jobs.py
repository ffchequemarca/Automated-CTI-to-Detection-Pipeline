"""Job repository: CRUD, cascade delete, and retention purge (RF-017 / QA-51)."""

from __future__ import annotations

import shutil
import threading
import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from typing import Any

from src.core.config import Settings
from src.core.logging import get_logger
from src.events import publish_job_state
from src.persistence.db import Database
from src.persistence.schema import ACTIVE_JOB_STATUSES
from src.persistence.volumes import job_exports_dir, job_rules_dir, purge_job_files

logger = get_logger(__name__)


class JobActiveError(Exception):
    """Raised when DELETE is blocked because the job is in an active stage."""

    def __init__(self, job_id: str, status: str) -> None:
        self.job_id = job_id
        self.status = status
        super().__init__(f"Job {job_id} is active (status={status})")


class JobNotFoundError(Exception):
    """Raised when a job_id does not exist."""

    def __init__(self, job_id: str) -> None:
        self.job_id = job_id
        super().__init__(f"Job {job_id} not found")


class JobNotRetryableError(Exception):
    """Raised when POST /retry targets a job that is not FAILED or INTERRUPTED."""

    def __init__(self, job_id: str, status: str) -> None:
        self.job_id = job_id
        self.status = status
        super().__init__(f"Job {job_id} is not retryable (status={status})")


RETRYABLE_JOB_STATUSES: frozenset[str] = frozenset({"FAILED", "INTERRUPTED"})


def _row_to_dict(row: Any) -> dict[str, Any]:
    return dict(row) if row is not None else {}


def get_job(db: Database, job_id: str) -> dict[str, Any] | None:
    row = db.execute("SELECT * FROM jobs WHERE id = ?", (job_id,)).fetchone()
    return _row_to_dict(row) if row else None


def list_jobs(
    db: Database, *, status: str | None = None, limit: int = 20, offset: int = 0
) -> tuple[int, list[dict[str, Any]]]:
    """Paginated job history (GET /jobs), newest first; returns (total, page)."""
    total = db.execute(
        "SELECT COUNT(*) AS c FROM jobs WHERE (:status IS NULL OR status = :status)",
        {"status": status},
    ).fetchone()["c"]
    rows = db.execute(
        """
        SELECT * FROM jobs WHERE (:status IS NULL OR status = :status)
        ORDER BY created_at DESC, id LIMIT :limit OFFSET :offset
        """,
        {"status": status, "limit": limit, "offset": offset},
    ).fetchall()
    return int(total), [dict(r) for r in rows]


def retry_job(db: Database, settings: Settings, job_id: str) -> dict[str, Any]:
    """POST /retry: archive the failed attempt, clear Module 1/2 rows and requeue (RF-016).

    The original upload is kept. Raises JobNotFoundError or JobNotRetryableError.
    """
    with db.immediate_transaction() as conn:
        job = conn.execute("SELECT * FROM jobs WHERE id = ?", (job_id,)).fetchone()
        if job is None:
            raise JobNotFoundError(job_id)
        if job["status"] not in RETRYABLE_JOB_STATUSES:
            raise JobNotRetryableError(job_id, job["status"])

        attempt = max(int(job["attempt_count"] or 0), 1)
        archived = conn.execute(
            "SELECT 1 FROM job_attempts WHERE job_id = ? AND attempt_number = ?",
            (job_id, attempt),
        ).fetchone()
        if archived is None:
            conn.execute(
                """
                INSERT INTO job_attempts (
                    id, job_id, attempt_number, final_status,
                    error_message, started_at, finished_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    str(uuid.uuid4()),
                    job_id,
                    attempt,
                    job["status"],
                    job["error_message"],
                    job["created_at"] if attempt == 1 else job["updated_at"],
                    job["updated_at"],
                ),
            )
        conn.execute("DELETE FROM extracted_iocs WHERE job_id = ?", (job_id,))
        conn.execute("DELETE FROM extracted_ttps WHERE job_id = ?", (job_id,))
        conn.execute("DELETE FROM detection_rules WHERE job_id = ?", (job_id,))
        conn.execute("DELETE FROM export_artifacts WHERE job_id = ?", (job_id,))
        conn.execute(
            """
            UPDATE jobs
            SET status = 'QUEUED',
                current_stage = 'queue',
                progress_pct = 0,
                attempt_count = ?,
                error_message = NULL,
                worker_id = NULL,
                leased_at = NULL,
                updated_at = CURRENT_TIMESTAMP
            WHERE id = ?
            """,
            (attempt + 1, job_id),
        )

    for path in (job_rules_dir(settings, job_id), job_exports_dir(settings, job_id)):
        shutil.rmtree(path, ignore_errors=True)
    logger.info("Job requeued job_id=%s attempt=%d", job_id, attempt + 1)
    publish_job_state(job_id=job_id, status="QUEUED", stage="queue", progress_pct=0)
    requeued = get_job(db, job_id)
    if requeued is None:
        raise JobNotFoundError(job_id)
    return requeued


def insert_job(
    db: Database,
    *,
    job_id: str | None = None,
    status: str = "QUEUED",
    current_stage: str = "queue",
    progress_pct: int = 0,
    source_filename: str | None = None,
    source_sha256: str | None = None,
    source_path: str | None = None,
    tlp: str = "TLP:CLEAR",
    llm_provider: str | None = None,
    llm_model: str | None = None,
    attempt_count: int = 0,
    worker_id: str | None = None,
    leased_at: str | None = None,
    created_at: str | None = None,
    updated_at: str | None = None,
    error_message: str | None = None,
    generate_sigma: bool = True,
    generate_yara: bool = True,
) -> dict[str, Any]:
    """Insert a job row (POST /jobs and tests)."""
    jid = job_id or str(uuid.uuid4())
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
    created = created_at or now
    updated = updated_at or now
    db.execute(
        """
        INSERT INTO jobs (
            id, status, current_stage, progress_pct,
            source_filename, source_sha256, source_path, tlp,
            llm_provider, llm_model, attempt_count,
            worker_id, leased_at, created_at, updated_at, error_message,
            generate_sigma, generate_yara
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            jid,
            status,
            current_stage,
            progress_pct,
            source_filename,
            source_sha256,
            source_path,
            tlp,
            llm_provider,
            llm_model,
            attempt_count,
            worker_id,
            leased_at,
            created,
            updated,
            error_message,
            int(generate_sigma),
            int(generate_yara),
        ),
    )
    job = get_job(db, jid)
    if job is None:
        raise RuntimeError(f"Job insert failed for id={jid}")
    return job


def update_job_stage(
    db: Database,
    job_id: str,
    *,
    worker_id: str,
    status: str,
    current_stage: str,
    progress_pct: int,
    release_lease: bool = False,
    error_message: str | None = None,
) -> bool:
    """
    Advance a leased job, renewing (or releasing) the lease.

    Only the worker holding the lease may write; returns False if the lease was
    lost (e.g. recovered as INTERRUPTED), so the caller must stop processing.
    """
    cursor = db.execute(
        """
        UPDATE jobs
        SET status = ?,
            current_stage = ?,
            progress_pct = ?,
            error_message = ?,
            worker_id = CASE WHEN ? THEN NULL ELSE worker_id END,
            leased_at = CASE WHEN ? THEN NULL ELSE CURRENT_TIMESTAMP END,
            updated_at = CURRENT_TIMESTAMP
        WHERE id = ? AND worker_id = ?
        """,
        (
            status,
            current_stage,
            progress_pct,
            error_message,
            release_lease,
            release_lease,
            job_id,
            worker_id,
        ),
    )
    return cursor.rowcount == 1


class LeaseLostError(RuntimeError):
    """Raised when the worker no longer owns the job lease."""


Stage = tuple[str, str, int]


class LeasedJobTracker:
    """Stage transitions for a job leased by one worker; every write re-checks ownership."""

    def __init__(self, db: Database, job_id: str, worker_id: str, stage: Stage) -> None:
        self._db = db
        self.job_id = job_id
        self.worker_id = worker_id
        self.stage = stage

    def advance(self, status: str, current_stage: str, progress: int, *, final: bool = False) -> None:
        """Move to a new stage (renewing the lease, or releasing it when ``final``)."""
        changed = (status, current_stage, progress) != self.stage
        if not update_job_stage(
            self._db,
            self.job_id,
            worker_id=self.worker_id,
            status=status,
            current_stage=current_stage,
            progress_pct=progress,
            release_lease=final,
        ):
            raise LeaseLostError(f"Worker {self.worker_id} lost lease on job {self.job_id}")
        self.stage = (status, current_stage, progress)
        if changed:
            publish_job_state(
                job_id=self.job_id,
                status=status,
                stage=current_stage,
                progress_pct=progress,
            )

    def renew(self) -> None:
        self.advance(*self.stage)

    @contextmanager
    def hold(self, interval_sec: float = 60) -> Iterator[None]:
        """Renew the lease while a single LLM call runs longer than the lease."""
        stop = threading.Event()

        def keepalive() -> None:
            while not stop.wait(interval_sec):
                try:
                    self.renew()
                except LeaseLostError:
                    return

        thread = threading.Thread(
            target=keepalive, name=f"lease-{self.job_id[:8]}", daemon=True
        )
        thread.start()
        try:
            yield
        finally:
            stop.set()
            thread.join(timeout=1)

    def fail(self, message: str) -> bool:
        """Mark FAILED at the current stage; ``message`` must not contain report content."""
        updated = update_job_stage(
            self._db,
            self.job_id,
            worker_id=self.worker_id,
            status="FAILED",
            current_stage=self.stage[1],
            progress_pct=self.stage[2],
            release_lease=True,
            error_message=message,
        )
        if updated:
            publish_job_state(
                job_id=self.job_id,
                status="FAILED",
                stage=self.stage[1],
                progress_pct=self.stage[2],
                message=message,
            )
        return updated


def count_job_children(db: Database, job_id: str) -> dict[str, int]:
    """Return iocs_count / ttps_count / rules_count for JobDetail."""
    row = db.execute(
        """
        SELECT
            (SELECT COUNT(*) FROM extracted_iocs WHERE job_id = :id) AS iocs_count,
            (SELECT COUNT(*) FROM extracted_ttps WHERE job_id = :id) AS ttps_count,
            (SELECT COUNT(*) FROM detection_rules WHERE job_id = :id) AS rules_count
        """,
        {"id": job_id},
    ).fetchone()
    return {
        "iocs_count": int(row["iocs_count"]),
        "ttps_count": int(row["ttps_count"]),
        "rules_count": int(row["rules_count"]),
    }


def delete_job(db: Database, settings: Settings, job_id: str) -> None:
    """
    DELETE /jobs cascade: remove SQLite row (ON DELETE CASCADE) + volume files.

    Raises JobNotFoundError or JobActiveError.
    """
    job = get_job(db, job_id)
    if job is None:
        raise JobNotFoundError(job_id)
    if job["status"] in ACTIVE_JOB_STATUSES:
        raise JobActiveError(job_id, job["status"])

    db.execute("DELETE FROM jobs WHERE id = ?", (job_id,))
    purge_job_files(settings, job_id)
    logger.info("Deleted job_id=%s (cascade + volumes)", job_id)


def purge_expired_jobs(db: Database, settings: Settings) -> int:
    """
    retention_purge_loop body: delete jobs older than DATA_RETENTION_DAYS.

    Returns the number of jobs purged.
    """
    if settings.data_retention_days <= 0:
        return 0

    cutoff = datetime.now(timezone.utc) - timedelta(days=settings.data_retention_days)
    cutoff_str = cutoff.strftime("%Y-%m-%d %H:%M:%S")
    rows = db.execute(
        """
        SELECT id FROM jobs
        WHERE updated_at < ?
          AND status NOT IN ('INGESTING', 'EXTRACTING_CTI', 'GENERATING_RULES',
                             'VALIDATING_RULES', 'EXPORTING')
        """,
        (cutoff_str,),
    ).fetchall()

    purged = 0
    for row in rows:
        job_id = row["id"]
        try:
            delete_job(db, settings, job_id)
            purged += 1
        except (JobActiveError, JobNotFoundError) as exc:
            logger.warning("Skip retention purge job_id=%s reason=%s", job_id, exc)
    if purged:
        logger.info("Retention purge removed %d job(s) older than %s", purged, cutoff_str)
    return purged
