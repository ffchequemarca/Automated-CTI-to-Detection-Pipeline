"""PATCH /api/v1/jobs/{jobId}/rules/{ruleId}: HITL revalidate/approve/reject (HU-09, Doc E §4)."""

from __future__ import annotations

import uuid
from pathlib import Path
from typing import Any

import pytest
from conftest import BROKEN_YARA_RULE, YARA_RULE, review_job
from fastapi.testclient import TestClient

from src.core.config import Settings
from src.module1_cti.attack_catalog import clear_catalog_cache
from src.persistence.db import Database

OVERBROAD_YARA = 'rule too_broad\n{\n    condition:\n        true\n}\n'


@pytest.fixture()
def job_id(db: Database, settings: Settings, mini_catalog: Path) -> str:
    return review_job(db, settings)


def _rules(client: TestClient, job_id: str) -> dict[str, dict[str, Any]]:
    rules = client.get(f"/api/v1/jobs/{job_id}/rules").json()["rules"]
    return {rule["rule_type"]: rule for rule in rules}


def _patch(client: TestClient, job_id: str, rule_id: str, body: Any) -> Any:
    return client.patch(f"/api/v1/jobs/{job_id}/rules/{rule_id}", json=body)


def _set_job_status(db: Database, job_id: str, status: str) -> None:
    with db.immediate_transaction() as conn:
        conn.execute("UPDATE jobs SET status = ? WHERE id = ?", (status, job_id))


def test_revalidate_fixed_content_becomes_valid(client: TestClient, job_id: str) -> None:
    yara = _rules(client, job_id)["yara"]
    assert yara["status"] == "invalid"

    response = _patch(client, job_id, yara["id"], {"content": YARA_RULE})

    assert response.status_code == 200
    body = response.json()
    assert (body["status"], body["validation_errors"]) == ("valid", [])
    assert body["content"] == YARA_RULE
    assert body["updated_at"].endswith("Z")
    assert _rules(client, job_id)["yara"]["content"] == YARA_RULE


def test_revalidate_broken_content_becomes_invalid(client: TestClient, job_id: str) -> None:
    sigma = _rules(client, job_id)["sigma"]

    body = _patch(client, job_id, sigma["id"], {"content": "title: x\ndetection: [\n"}).json()

    assert body["status"] == "invalid"
    assert body["validation_errors"]


def test_approve_valid_rule(client: TestClient, job_id: str) -> None:
    sigma = _rules(client, job_id)["sigma"]

    response = _patch(client, job_id, sigma["id"], {"status": "approved"})

    assert response.status_code == 200
    assert response.json()["status"] == "approved"
    assert response.json()["content"] == sigma["content"]


def test_approve_invalid_rule_is_422_and_unchanged(client: TestClient, job_id: str) -> None:
    yara = _rules(client, job_id)["yara"]

    response = _patch(client, job_id, yara["id"], {"status": "approved"})

    assert response.status_code == 422
    assert response.json()["type"] == "urn:cti-pipeline:error:invalid-rule-syntax"
    assert "undefined string" in response.json()["detail"]
    assert _rules(client, job_id)["yara"]["status"] == "invalid"


def test_approve_overbroad_content_is_422_and_not_saved(client: TestClient, job_id: str) -> None:
    yara = _rules(client, job_id)["yara"]

    response = _patch(client, job_id, yara["id"],
                      {"content": OVERBROAD_YARA, "status": "approved"})

    assert response.status_code == 422
    assert "overbroad" in response.json()["detail"]
    assert _rules(client, job_id)["yara"]["content"] == BROKEN_YARA_RULE


def test_reject_and_draft_do_not_require_valid_syntax(client: TestClient, job_id: str) -> None:
    yara = _rules(client, job_id)["yara"]

    rejected = _patch(client, job_id, yara["id"], {"status": "rejected"})
    draft = _patch(client, job_id, yara["id"], {"content": "rule broken {", "status": "draft"})

    assert (rejected.status_code, rejected.json()["status"]) == (200, "rejected")
    assert (draft.status_code, draft.json()["status"]) == (200, "draft")
    assert draft.json()["validation_errors"]
    assert draft.json()["content"] == "rule broken {"


def test_edit_allowed_after_export_completed(client: TestClient, db: Database, job_id: str) -> None:
    _set_job_status(db, job_id, "COMPLETED")
    sigma = _rules(client, job_id)["sigma"]

    assert _patch(client, job_id, sigma["id"], {"status": "rejected"}).status_code == 200


# BDD (HU-09): Bloqueo de edición durante exportación activa
def test_patch_during_exporting_is_409_locked(
    client: TestClient, db: Database, job_id: str
) -> None:
    sigma = _rules(client, job_id)["sigma"]
    _set_job_status(db, job_id, "EXPORTING")

    response = _patch(client, job_id, sigma["id"], {"status": "approved"})

    assert response.status_code == 409
    assert response.json()["type"] == "urn:cti-pipeline:error:job-exporting-locked"
    assert _rules(client, job_id)["sigma"]["status"] == "valid"


def test_patch_while_processing_is_409_not_allowed(
    client: TestClient, db: Database, job_id: str
) -> None:
    sigma = _rules(client, job_id)["sigma"]
    _set_job_status(db, job_id, "VALIDATING_RULES")

    response = _patch(client, job_id, sigma["id"], {"content": sigma["content"]})

    assert response.status_code == 409
    assert response.json()["type"] == "urn:cti-pipeline:error:rule-edit-not-allowed"


def test_unknown_job_or_rule_is_404(client: TestClient, job_id: str) -> None:
    sigma_id = _rules(client, job_id)["sigma"]["id"]

    unknown_job = _patch(client, str(uuid.uuid4()), sigma_id, {"status": "approved"})
    unknown_rule = _patch(client, job_id, str(uuid.uuid4()), {"status": "approved"})

    assert unknown_job.json()["type"] == "urn:cti-pipeline:error:job-not-found"
    assert unknown_rule.status_code == 404
    assert unknown_rule.json()["type"] == "urn:cti-pipeline:error:rule-not-found"


@pytest.mark.parametrize(
    "body",
    [{}, [], {"status": "valid"}, {"content": 42}, {"status": None, "content": None}],
)
def test_invalid_body_is_422(client: TestClient, job_id: str, body: Any) -> None:
    sigma_id = _rules(client, job_id)["sigma"]["id"]

    response = _patch(client, job_id, sigma_id, body)

    assert response.status_code == 422
    assert response.json()["type"] == "urn:cti-pipeline:error:validation-error"


def test_non_json_body_is_422(client: TestClient, job_id: str) -> None:
    sigma_id = _rules(client, job_id)["sigma"]["id"]

    response = client.patch(f"/api/v1/jobs/{job_id}/rules/{sigma_id}", content=b"not json",
                            headers={"content-type": "application/json"})

    assert response.status_code == 422


def test_missing_catalog_is_503(
    client: TestClient, job_id: str, mini_catalog: Path
) -> None:
    sigma = _rules(client, job_id)["sigma"]
    mini_catalog.unlink()
    clear_catalog_cache()

    response = _patch(client, job_id, sigma["id"], {"content": sigma["content"]})

    assert response.status_code == 503
    assert response.json()["type"] == "urn:cti-pipeline:error:catalog-unavailable"
