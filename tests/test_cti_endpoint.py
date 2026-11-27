"""HU-05 T-205: GET /api/v1/jobs/{jobId}/cti with 409 cti-not-ready and linked_rule_ids."""

from __future__ import annotations

import uuid

import pytest
from fastapi.testclient import TestClient

from src.persistence.cti import IocRow, TtpRow, replace_cti_results
from src.persistence.db import Database
from src.persistence.jobs import insert_job


def _seed_ready_job(db: Database) -> str:
    job_id = str(uuid.uuid4())
    insert_job(
        db,
        job_id=job_id,
        status="EXTRACTING_CTI",
        current_stage="module1_extraction",
        worker_id="w1",
    )
    replace_cti_results(
        db,
        job_id,
        "w1",
        [IocRow("ipv4", "5.199.168.24", "5[.]199[.]168[.]24", "beacon to 5[.]199[.]168[.]24")],
        [
            TtpRow("T1059.001", "Execution", "PowerShell", True, "encoded PowerShell"),
            TtpRow("T9999", "", "", False, "injected"),
        ],
    )
    db.execute(
        "UPDATE jobs SET status = 'READY_FOR_REVIEW', current_stage = 'module3_review' "
        "WHERE id = ?",
        (job_id,),
    )
    return job_id


def test_cti_results_returned_with_both_ioc_fields(client: TestClient, db: Database) -> None:
    job_id = _seed_ready_job(db)
    response = client.get(f"/api/v1/jobs/{job_id}/cti")
    assert response.status_code == 200
    body = response.json()
    assert body["job_id"] == job_id
    assert body["iocs"] == [
        {
            "id": body["iocs"][0]["id"],
            "ioc_type": "ipv4",
            "value_defanged": "5[.]199[.]168[.]24",
            "value_raw": "5.199.168.24",
            "source_excerpt": "beacon to 5[.]199[.]168[.]24",
        }
    ]
    ttps = {t["attack_id"]: t for t in body["ttps"]}
    assert ttps["T1059.001"]["is_valid_attack_id"] is True
    assert ttps["T9999"]["is_valid_attack_id"] is False
    assert all(t["linked_rule_ids"] == [] for t in body["ttps"])


# BDD (HU-06 preview): source_ttp_ids <-> linked_rule_ids traceability
def test_linked_rule_ids_reflect_rule_ttp_links(client: TestClient, db: Database) -> None:
    job_id = _seed_ready_job(db)
    ttp_id = db.execute(
        "SELECT id FROM extracted_ttps WHERE job_id = ? AND attack_id = 'T1059.001'", (job_id,)
    ).fetchone()["id"]
    rule_id = str(uuid.uuid4())
    db.execute(
        "INSERT INTO detection_rules (id, job_id, rule_type, title, file_path) "
        "VALUES (?, ?, 'sigma', 'PS', '/data/rules/x.yml')",
        (rule_id, job_id),
    )
    db.execute("INSERT INTO rule_ttp_links (rule_id, ttp_id) VALUES (?, ?)", (rule_id, ttp_id))

    ttps = {t["attack_id"]: t for t in client.get(f"/api/v1/jobs/{job_id}/cti").json()["ttps"]}
    assert ttps["T1059.001"]["linked_rule_ids"] == [rule_id]
    assert ttps["T9999"]["linked_rule_ids"] == []


@pytest.mark.parametrize(
    "status", ["QUEUED", "INGESTING", "EXTRACTING_CTI", "FAILED", "INTERRUPTED"]
)
def test_cti_not_ready_returns_409(client: TestClient, db: Database, status: str) -> None:
    job_id = str(uuid.uuid4())
    insert_job(db, job_id=job_id, status=status)
    response = client.get(f"/api/v1/jobs/{job_id}/cti")
    assert response.status_code == 409
    assert response.json()["type"] == "urn:cti-pipeline:error:cti-not-ready"


@pytest.mark.parametrize("status", ["GENERATING_RULES", "READY_FOR_REVIEW", "COMPLETED"])
def test_cti_available_after_extraction(client: TestClient, db: Database, status: str) -> None:
    job_id = str(uuid.uuid4())
    insert_job(db, job_id=job_id, status=status)
    response = client.get(f"/api/v1/jobs/{job_id}/cti")
    assert response.status_code == 200
    assert response.json() == {"job_id": job_id, "iocs": [], "ttps": []}


@pytest.mark.parametrize("job_id", [str(uuid.uuid4()), "../etc/passwd"])
def test_cti_unknown_job_returns_404(client: TestClient, job_id: str) -> None:
    response = client.get(f"/api/v1/jobs/{job_id}/cti")
    assert response.status_code == 404
