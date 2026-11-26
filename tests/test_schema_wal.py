"""HU-03 T-105: SQLite WAL pragmas and ON DELETE CASCADE schema."""

from __future__ import annotations

from src.persistence.db import Database
from src.persistence.jobs import insert_job


def test_wal_and_foreign_keys_enabled(db: Database) -> None:
    assert db.is_wal_enabled() is True
    row = db.execute("PRAGMA foreign_keys;").fetchone()
    assert row[0] == 1


def test_cascade_deletes_children(db: Database) -> None:
    insert_job(db, job_id="cascade-job", status="COMPLETED", current_stage="module3_export")
    db.execute(
        """
        INSERT INTO extracted_iocs (id, job_id, ioc_type, value_raw)
        VALUES ('ioc-1', 'cascade-job', 'domain', 'evil.test')
        """
    )
    db.execute(
        """
        INSERT INTO job_attempts
            (id, job_id, attempt_number, final_status, started_at)
        VALUES ('att-1', 'cascade-job', 1, 'FAILED', CURRENT_TIMESTAMP)
        """
    )
    db.execute("DELETE FROM jobs WHERE id = ?", ("cascade-job",))
    assert db.execute(
        "SELECT COUNT(*) AS c FROM extracted_iocs WHERE job_id = 'cascade-job'"
    ).fetchone()["c"] == 0
    assert db.execute(
        "SELECT COUNT(*) AS c FROM job_attempts WHERE job_id = 'cascade-job'"
    ).fetchone()["c"] == 0
