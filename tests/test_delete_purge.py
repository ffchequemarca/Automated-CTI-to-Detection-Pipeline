"""HU-03: DELETE /jobs cascade + retention_purge_loop (RF-017 / QA-51)."""

from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

from fastapi.testclient import TestClient

from src.core.config import Settings
from src.persistence.db import Database
from src.persistence.jobs import get_job, insert_job, purge_expired_jobs
from src.persistence.volumes import (
    job_exports_dir,
    job_rules_dir,
    job_upload_dir,
)


def _seed_completed_job_with_artifacts(
    db: Database, settings: Settings, job_id: str, *, updated_at: str | None = None
) -> None:
    insert_job(
        db,
        job_id=job_id,
        status="COMPLETED",
        current_stage="module3_export",
        progress_pct=100,
        source_filename="report.md",
        source_path=str(job_upload_dir(settings, job_id) / "report.md"),
        updated_at=updated_at,
        created_at=updated_at,
    )
    ioc_id = str(uuid.uuid4())
    ttp_id = str(uuid.uuid4())
    rule_id = str(uuid.uuid4())
    export_id = str(uuid.uuid4())

    db.execute(
        """
        INSERT INTO extracted_iocs (id, job_id, ioc_type, value_raw, value_defanged)
        VALUES (?, ?, 'ipv4', '1.2.3.4', '1[.]2[.]3[.]4')
        """,
        (ioc_id, job_id),
    )
    db.execute(
        """
        INSERT INTO extracted_ttps
            (id, job_id, attack_id, tactic, technique_name, is_valid_attack_id)
        VALUES (?, ?, 'T1059.001', 'execution', 'PowerShell', 1)
        """,
        (ttp_id, job_id),
    )
    rule_path = job_rules_dir(settings, job_id) / f"{rule_id}.yml"
    db.execute(
        """
        INSERT INTO detection_rules
            (id, job_id, rule_type, title, status, file_path)
        VALUES (?, ?, 'sigma', 'Test Rule', 'approved', ?)
        """,
        (rule_id, job_id, str(rule_path)),
    )
    db.execute(
        "INSERT INTO rule_ttp_links (rule_id, ttp_id) VALUES (?, ?)",
        (rule_id, ttp_id),
    )
    export_path = job_exports_dir(settings, job_id) / f"{export_id}.zip"
    db.execute(
        """
        INSERT INTO export_artifacts (id, job_id, format, status, file_path)
        VALUES (?, ?, 'zip', 'READY', ?)
        """,
        (export_id, job_id, str(export_path)),
    )

    upload = job_upload_dir(settings, job_id)
    rules = job_rules_dir(settings, job_id)
    exports = job_exports_dir(settings, job_id)
    upload.mkdir(parents=True, exist_ok=True)
    rules.mkdir(parents=True, exist_ok=True)
    exports.mkdir(parents=True, exist_ok=True)
    (upload / "report.md").write_text("# CTI\n", encoding="utf-8")
    rule_path.write_text("title: test\n", encoding="utf-8")
    export_path.write_bytes(b"PK\x03\x04")


def test_delete_job_cascades_db_and_volumes(
    client: TestClient, db: Database, settings: Settings
) -> None:
    job_id = "550e8400-e29b-41d4-a716-446655440000"
    _seed_completed_job_with_artifacts(db, settings, job_id)

    assert job_upload_dir(settings, job_id).exists()
    assert get_job(db, job_id) is not None

    response = client.delete(f"/api/v1/jobs/{job_id}")
    assert response.status_code == 204

    assert get_job(db, job_id) is None
    assert db.execute(
        "SELECT COUNT(*) AS c FROM extracted_iocs WHERE job_id = ?", (job_id,)
    ).fetchone()["c"] == 0
    assert db.execute(
        "SELECT COUNT(*) AS c FROM detection_rules WHERE job_id = ?", (job_id,)
    ).fetchone()["c"] == 0
    assert db.execute(
        "SELECT COUNT(*) AS c FROM rule_ttp_links"
    ).fetchone()["c"] == 0
    assert db.execute(
        "SELECT COUNT(*) AS c FROM export_artifacts WHERE job_id = ?", (job_id,)
    ).fetchone()["c"] == 0

    assert not job_upload_dir(settings, job_id).exists()
    assert not job_rules_dir(settings, job_id).exists()
    assert not job_exports_dir(settings, job_id).exists()


def test_delete_active_job_returns_409(
    client: TestClient, db: Database, settings: Settings
) -> None:
    job_id = str(uuid.uuid4())
    insert_job(
        db,
        job_id=job_id,
        status="INGESTING",
        current_stage="module1_ingestion",
        worker_id="worker-1",
    )
    response = client.delete(f"/api/v1/jobs/{job_id}")
    assert response.status_code == 409
    assert response.json()["type"] == "urn:cti-pipeline:error:job-active"
    assert get_job(db, job_id) is not None


def test_delete_missing_job_returns_404(client: TestClient) -> None:
    response = client.delete("/api/v1/jobs/00000000-0000-0000-0000-000000000000")
    assert response.status_code == 404


def test_retention_purge_removes_old_keeps_recent(
    db: Database, settings: Settings, tmp_data_dir: Path
) -> None:
    old_ts = (
        datetime.now(timezone.utc) - timedelta(days=settings.data_retention_days + 1)
    ).strftime("%Y-%m-%d %H:%M:%S")
    recent_ts = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")

    old_id = "old-job-0001"
    recent_id = "recent-job-0001"
    _seed_completed_job_with_artifacts(db, settings, old_id, updated_at=old_ts)
    _seed_completed_job_with_artifacts(db, settings, recent_id, updated_at=recent_ts)

    purged = purge_expired_jobs(db, settings)
    assert purged == 1
    assert get_job(db, old_id) is None
    assert get_job(db, recent_id) is not None
    assert not job_upload_dir(settings, old_id).exists()
    assert job_upload_dir(settings, recent_id).exists()
