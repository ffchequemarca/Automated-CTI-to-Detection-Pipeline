"""HU-03 T-105: SQLite WAL pragmas and ON DELETE CASCADE schema."""

from __future__ import annotations

import re
import sqlite3
from pathlib import Path

from src.persistence.db import Database
from src.persistence.jobs import insert_job
from src.persistence.schema import SCHEMA_SQL


def test_migration_adds_generate_flags_to_existing_database(tmp_path: Path) -> None:
    path = tmp_path / "legacy.sqlite"
    legacy_schema = re.sub(r"^\s*generate_(sigma|yara)\s.*\n", "", SCHEMA_SQL, flags=re.MULTILINE)
    conn = sqlite3.connect(path)
    conn.executescript(legacy_schema)
    conn.execute(
        "INSERT INTO jobs (id, source_filename, status, current_stage) "
        "VALUES ('legacy', 'r.txt', 'QUEUED', 'queue')"
    )
    conn.commit()
    conn.close()

    db = Database(path)
    Database(path).close()  # second init is a no-op
    columns = {row["name"] for row in db.execute("PRAGMA table_info(jobs);")}
    assert {"generate_sigma", "generate_yara"} <= columns
    row = db.execute("SELECT generate_sigma, generate_yara FROM jobs WHERE id = 'legacy'").fetchone()
    assert (row["generate_sigma"], row["generate_yara"]) == (1, 1)
    db.close()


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
