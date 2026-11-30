"""Atomic job claim via BEGIN IMMEDIATE and lease recovery (Doc D §5.1 / QA-19)."""

from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

from src.core.config import Settings
from src.core.logging import get_logger
from src.events import publish_job_state
from src.persistence.db import Database
from src.persistence.exports import restore_job_after_export
from src.persistence.jobs import get_job

logger = get_logger(__name__)


def claim_next_job(db: Database, worker_id: str) -> dict[str, Any] | None:
    """
    Atomically claim the oldest QUEUED job (Doc D §5.1 canonical SQL).

    Exactly one concurrent worker wins; others get None.
    """
    with db.immediate_transaction() as conn:
        cursor = conn.execute(
            """
            UPDATE jobs
            SET status = 'INGESTING',
                current_stage = 'module1_ingestion',
                progress_pct = 15,
                worker_id = ?,
                leased_at = CURRENT_TIMESTAMP,
                updated_at = CURRENT_TIMESTAMP
            WHERE id = (
                SELECT id FROM jobs
                WHERE status = 'QUEUED'
                ORDER BY created_at ASC
                LIMIT 1
            )
            RETURNING *
            """,
            (worker_id,),
        )
        row = cursor.fetchone()
    if row is None:
        return None
    job = dict(row)
    publish_job_state(
        job_id=job["id"],
        status=job["status"],
        stage=job["current_stage"],
        progress_pct=int(job["progress_pct"]),
    )
    logger.info(
        "Claimed job_id=%s worker_id=%s status=%s",
        job["id"],
        worker_id,
        job["status"],
    )
    return job


def claim_next_export(db: Database, worker_id: str) -> dict[str, Any] | None:
    """Atomically claim the oldest QUEUED export artifact (QA-49)."""
    with db.immediate_transaction() as conn:
        cursor = conn.execute(
            """
            UPDATE export_artifacts
            SET status = 'PROCESSING',
                worker_id = ?,
                leased_at = CURRENT_TIMESTAMP
            WHERE id = (
                SELECT id FROM export_artifacts
                WHERE status = 'QUEUED'
                ORDER BY created_at ASC
                LIMIT 1
            )
            RETURNING *
            """,
            (worker_id,),
        )
        row = cursor.fetchone()
    return dict(row) if row else None


def recover_expired_leases(db: Database, settings: Settings) -> int:
    """
    Mark leased analysis jobs as INTERRUPTED when lease exceeds timeout (QA-50).

    Export-only recovery: PROCESSING exports → FAILED; parent job restored to
    READY_FOR_REVIEW (or COMPLETED if another READY artifact exists).
    """
    recovered = 0
    interrupted: list[dict[str, Any]] = []
    restored_job_ids: list[str] = []
    timeout = settings.worker_lease_timeout_sec
    cutoff = datetime.now(timezone.utc) - timedelta(seconds=timeout)
    cutoff_str = cutoff.strftime("%Y-%m-%d %H:%M:%S")

    with db.immediate_transaction() as conn:
        # Status literals are the closed LEASED_ANALYSIS_STATUSES set (Doc D §5.1).
        rows = conn.execute(
            """
            SELECT id, status, current_stage, progress_pct, attempt_count, worker_id, leased_at
            FROM jobs
            WHERE status IN (
                'INGESTING',
                'EXTRACTING_CTI',
                'GENERATING_RULES',
                'VALIDATING_RULES'
            )
              AND leased_at IS NOT NULL
              AND leased_at < ?
            """,
            (cutoff_str,),
        ).fetchall()

        for row in rows:
            job_id = row["id"]
            # Archive the current attempt; POST /retry starts the next one.
            attempt_number = max(int(row["attempt_count"] or 0), 1)
            attempt_id = str(uuid.uuid4())
            now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
            conn.execute(
                """
                INSERT INTO job_attempts (
                    id, job_id, attempt_number, final_status,
                    error_message, started_at, finished_at
                ) VALUES (?, ?, ?, 'INTERRUPTED', ?, ?, ?)
                """,
                (
                    attempt_id,
                    job_id,
                    attempt_number,
                    f"Lease expired after {timeout}s (worker={row['worker_id']})",
                    row["leased_at"] or now,
                    now,
                ),
            )
            conn.execute(
                """
                UPDATE jobs
                SET status = 'INTERRUPTED',
                    worker_id = NULL,
                    leased_at = NULL,
                    error_message = ?,
                    updated_at = CURRENT_TIMESTAMP
                WHERE id = ?
                """,
                (f"Lease expired after {timeout}s", job_id),
            )
            recovered += 1
            interrupted.append({
                "job_id": job_id,
                "stage": row["current_stage"],
                "progress_pct": int(row["progress_pct"]),
                "message": f"Lease expired after {timeout}s",
            })
            logger.warning(
                "Lease recovery INTERRUPTED job_id=%s previous_status=%s",
                job_id,
                row["status"],
            )

        # Export-only recovery (QA-50): fail expired PROCESSING exports.
        export_rows = conn.execute(
            """
            SELECT id, job_id FROM export_artifacts
            WHERE status = 'PROCESSING'
              AND leased_at IS NOT NULL
              AND leased_at < ?
            """,
            (cutoff_str,),
        ).fetchall()

        affected_job_ids: set[str] = set()
        for erow in export_rows:
            conn.execute(
                """
                UPDATE export_artifacts
                SET status = 'FAILED',
                    error_message = 'Export lease expired',
                    worker_id = NULL,
                    leased_at = NULL
                WHERE id = ?
                """,
                (erow["id"],),
            )
            affected_job_ids.add(erow["job_id"])
            recovered += 1

        for job_id in affected_job_ids:
            restore_job_after_export(conn, job_id)
            restored_job_ids.append(job_id)

    for item in interrupted:
        publish_job_state(
            job_id=item["job_id"],
            status="INTERRUPTED",
            stage=item["stage"],
            progress_pct=item["progress_pct"],
            message=item["message"],
        )
    for job_id in restored_job_ids:
        job = get_job(db, job_id)
        if job is not None:
            publish_job_state(
                job_id=job_id,
                status=job["status"],
                stage=job["current_stage"],
                progress_pct=int(job["progress_pct"]),
                message=job["error_message"],
            )
    return recovered
