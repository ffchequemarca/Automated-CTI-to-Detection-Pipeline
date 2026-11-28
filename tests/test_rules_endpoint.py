"""HU-06/HU-07 T-305: GET /api/v1/jobs/{jobId}/rules with filters and bidirectional traceability."""

from __future__ import annotations

import re
import uuid
from pathlib import Path

import pytest
from conftest import SIGMA_RULE, YARA_RULE
from fastapi.testclient import TestClient

from src.core.config import Settings
from src.persistence.cti import IocRow, TtpRow, replace_cti_results
from src.persistence.db import Database
from src.persistence.jobs import insert_job
from src.persistence.rules import RuleRow, replace_rules


def _seed_job_with_rules(db: Database, settings: Settings) -> str:
    job_id = str(uuid.uuid4())
    insert_job(
        db,
        job_id=job_id,
        status="VALIDATING_RULES",
        current_stage="module2_validation",
        worker_id="w1",
    )
    replace_cti_results(
        db,
        job_id,
        "w1",
        [IocRow("domain", "beacon.adv-test.example", "beacon[.]adv-test[.]example")],
        [
            TtpRow("T1059.001", "Execution", "PowerShell", True, "encoded PowerShell"),
            TtpRow("T1105", "Command and Control", "Ingress Tool Transfer", True, "download"),
            TtpRow("T9999", "", "", False, "injected"),
        ],
    )
    replace_rules(
        db,
        settings,
        job_id,
        "w1",
        [
            RuleRow(
                "sigma", "Encoded PowerShell", SIGMA_RULE, ["T1059.001", "T1105"],
                ["attack.execution", "attack.t1059.001"], status="valid",
            ),
            RuleRow(
                "yara", "adv_beacon_loader", YARA_RULE, ["T1105", "T9999"],
                ["attack.t1105"], status="invalid", retry_count=2,
                validation_errors=["overbroad: demo"],
            ),
        ],
    )
    db.execute(
        "UPDATE jobs SET status = 'READY_FOR_REVIEW', current_stage = 'module3_review', "
        "worker_id = NULL WHERE id = ?",
        (job_id,),
    )
    return job_id


def test_rules_listed_with_content_from_file(
    client: TestClient, db: Database, settings: Settings
) -> None:
    job_id = _seed_job_with_rules(db, settings)
    response = client.get(f"/api/v1/jobs/{job_id}/rules")
    assert response.status_code == 200
    body = response.json()
    assert body["job_id"] == job_id
    by_type = {r["rule_type"]: r for r in body["rules"]}
    assert by_type["sigma"]["content"] == SIGMA_RULE
    assert by_type["yara"]["content"] == YARA_RULE
    assert by_type["yara"]["retry_count"] == 2
    assert by_type["yara"]["validation_errors"] == ["overbroad: demo"]
    assert by_type["sigma"]["attack_tags"] == ["attack.execution", "attack.t1059.001"]
    for rule in body["rules"]:
        uuid.UUID(rule["id"])
        assert rule["job_id"] == job_id
        assert re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z", rule["updated_at"])


def test_bidirectional_traceability_with_cti(
    client: TestClient, db: Database, settings: Settings
) -> None:
    job_id = _seed_job_with_rules(db, settings)
    rules = client.get(f"/api/v1/jobs/{job_id}/rules").json()["rules"]
    ttps = client.get(f"/api/v1/jobs/{job_id}/cti").json()["ttps"]

    from_rules = {(r["id"], ttp_id) for r in rules for ttp_id in r["source_ttp_ids"]}
    from_ttps = {(rule_id, t["id"]) for t in ttps for rule_id in t["linked_rule_ids"]}
    assert from_rules == from_ttps
    assert len(from_rules) == 3

    attack_by_ttp = {t["id"]: t["attack_id"] for t in ttps}
    yara = next(r for r in rules if r["rule_type"] == "yara")
    assert [attack_by_ttp[t] for t in yara["source_ttp_ids"]] == ["T1105"]
    invalid = next(t for t in ttps if t["attack_id"] == "T9999")
    assert invalid["linked_rule_ids"] == []


@pytest.mark.parametrize(
    ("query", "expected"),
    [
        ("rule_type=sigma", ["sigma"]),
        ("rule_type=yara", ["yara"]),
        ("status=valid", ["sigma"]),
        ("status=invalid&rule_type=yara", ["yara"]),
        ("status=approved", []),
    ],
)
def test_filters(
    client: TestClient, db: Database, settings: Settings, query: str, expected: list[str]
) -> None:
    job_id = _seed_job_with_rules(db, settings)
    rules = client.get(f"/api/v1/jobs/{job_id}/rules?{query}").json()["rules"]
    assert [r["rule_type"] for r in rules] == expected


@pytest.mark.parametrize("query", ["rule_type=snort", "status=pending", "status="])
def test_invalid_filter_returns_422_problem(
    client: TestClient, db: Database, settings: Settings, query: str
) -> None:
    job_id = _seed_job_with_rules(db, settings)
    response = client.get(f"/api/v1/jobs/{job_id}/rules?{query}")
    assert response.status_code == 422
    assert response.headers["content-type"].startswith("application/problem+json")
    assert response.json()["type"] == "urn:cti-pipeline:error:validation-error"


@pytest.mark.parametrize("job_id", [str(uuid.uuid4()), "not-a-uuid"])
def test_unknown_job_returns_404(client: TestClient, job_id: str) -> None:
    response = client.get(f"/api/v1/jobs/{job_id}/rules")
    assert response.status_code == 404
    assert response.json()["type"] == "urn:cti-pipeline:error:job-not-found"


def test_job_without_rules_returns_empty_list(client: TestClient, db: Database) -> None:
    job_id = str(uuid.uuid4())
    insert_job(db, job_id=job_id)
    response = client.get(f"/api/v1/jobs/{job_id}/rules")
    assert response.status_code == 200
    assert response.json() == {"job_id": job_id, "rules": []}


def test_file_path_outside_rules_dir_is_not_read(
    client: TestClient, db: Database, settings: Settings, tmp_path: Path
) -> None:
    job_id = _seed_job_with_rules(db, settings)
    outside = tmp_path / "secret.txt"
    outside.write_text("do not leak", encoding="utf-8")
    db.execute(
        "UPDATE detection_rules SET file_path = ? WHERE job_id = ? AND rule_type = 'sigma'",
        (str(outside), job_id),
    )
    sigma = client.get(f"/api/v1/jobs/{job_id}/rules?rule_type=sigma").json()["rules"][0]
    assert sigma["content"] == ""
