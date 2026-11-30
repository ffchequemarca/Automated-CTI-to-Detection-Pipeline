"""Export artifacts repository (RF-013A, QA-34, QA-49, QA-50)."""

from __future__ import annotations

import sqlite3
import uuid
from pathlib import Path
from typing import Any

from src.core.config import Settings
from src.core.logging import get_logger
from src.events import publish_job_state
from src.persistence.db import Database
from src.persistence.jobs import JobNotFoundError
from src.persistence.rules import REVIEWABLE_JOB_STATUSES
from src.persistence.volumes import job_exports_dir

logger = get_logger(__name__)


class ExportNotAllowedError(Exception):
    """Raised when the job is not READY_FOR_REVIEW or COMPLETED."""

    def __init__(self, job_status: str) -> None:
        self.job_status = job_status
        super().__init__(f"Export not allowed while job status={job_status}")


class ExportInProgressError(Exception):
    """Raised when the job already has an active export (status EXPORTING)."""


def create_export(db: Database, job_id: str, export_format: str) -> dict[str, Any]:
    """Queue an export artifact and move the job to EXPORTING in one transaction."""
    export_id = str(uuid.uuid4())
    with db.immediate_transaction() as conn:
        job = conn.execute("SELECT status FROM jobs WHERE id = ?", (job_id,)).fetchone()
        if job is None:
            raise JobNotFoundError(job_id)
        if job["status"] == "EXPORTING":
            raise ExportInProgressError(job_id)
        if job["status"] not in REVIEWABLE_JOB_STATUSES:
            raise ExportNotAllowedError(job["status"])
        conn.execute(
            "INSERT INTO export_artifacts (id, job_id, format, status) VALUES (?, ?, ?, 'QUEUED')",
            (export_id, job_id, export_format),
        )
        conn.execute(
            """
            UPDATE jobs
            SET status = 'EXPORTING', current_stage = 'module3_export', progress_pct = 95,
                updated_at = CURRENT_TIMESTAMP
            WHERE id = ?
            """,
            (job_id,),
        )
    publish_job_state(job_id=job_id, status="EXPORTING", stage="module3_export", progress_pct=95)
    logger.info("Export queued job_id=%s export_id=%s format=%s", job_id, export_id, export_format)
    artifact = get_export(db, job_id, export_id)
    if artifact is None:
        raise RuntimeError(f"Export insert failed for id={export_id}")
    return artifact


def list_exports(db: Database, job_id: str) -> list[dict[str, Any]]:
    rows = db.execute(
        "SELECT * FROM export_artifacts WHERE job_id = ? ORDER BY created_at DESC, rowid DESC",
        (job_id,),
    ).fetchall()
    return [dict(r) for r in rows]


def get_export(db: Database, job_id: str, export_id: str) -> dict[str, Any] | None:
    row = db.execute(
        "SELECT * FROM export_artifacts WHERE id = ? AND job_id = ?", (export_id, job_id)
    ).fetchone()
    return dict(row) if row else None


def export_file(settings: Settings, artifact: dict[str, Any]) -> Path | None:
    """Resolved artifact path if it exists inside the job exports directory."""
    if not artifact.get("file_path"):
        return None
    base = job_exports_dir(settings, artifact["job_id"]).resolve()
    path = Path(artifact["file_path"]).resolve()
    return path if path.is_relative_to(base) and path.is_file() else None


def restore_job_after_export(conn: sqlite3.Connection, job_id: str) -> None:
    """Leave EXPORTING once no export is active: COMPLETED if any artifact is READY."""
    active = conn.execute(
        "SELECT COUNT(*) AS c FROM export_artifacts "
        "WHERE job_id = ? AND status IN ('QUEUED', 'PROCESSING')",
        (job_id,),
    ).fetchone()["c"]
    if active:
        return
    ready = conn.execute(
        "SELECT COUNT(*) AS c FROM export_artifacts WHERE job_id = ? AND status = 'READY'",
        (job_id,),
    ).fetchone()["c"]
    status, stage, progress = (
        ("COMPLETED", "module3_export", 100) if ready else ("READY_FOR_REVIEW", "module3_review", 90)
    )
    conn.execute(
        """
        UPDATE jobs
        SET status = ?, current_stage = ?, progress_pct = ?,
            worker_id = NULL, leased_at = NULL, updated_at = CURRENT_TIMESTAMP
        WHERE id = ? AND status = 'EXPORTING'
        """,
        (status, stage, progress, job_id),
    )


def finish_export(
    db: Database,
    artifact_id: str,
    worker_id: str,
    *,
    file_path: Path | None = None,
    error_message: str | None = None,
) -> bool:
    """Mark a leased artifact READY (with ``file_path``) or FAILED and restore the job.

    Returns False when the worker no longer owns the artifact lease.
    """
    status = "READY" if error_message is None else "FAILED"
    with db.immediate_transaction() as conn:
        row = conn.execute(
            "SELECT job_id FROM export_artifacts "
            "WHERE id = ? AND worker_id = ? AND status = 'PROCESSING'",
            (artifact_id, worker_id),
        ).fetchone()
        if row is None:
            return False
        conn.execute(
            """
            UPDATE export_artifacts
            SET status = ?, file_path = ?, error_message = ?, worker_id = NULL, leased_at = NULL
            WHERE id = ?
            """,
            (status, str(file_path) if file_path else None, error_message, artifact_id),
        )
        restore_job_after_export(conn, row["job_id"])
        job_id = row["job_id"]
    job = db.execute(
        "SELECT status, current_stage, progress_pct, error_message FROM jobs WHERE id = ?",
        (job_id,),
    ).fetchone()
    if job is not None:
        publish_job_state(
            job_id=job_id,
            status=job["status"],
            stage=job["current_stage"],
            progress_pct=int(job["progress_pct"]),
            message=job["error_message"],
        )
    return True
