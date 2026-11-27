"""HU-04 T-201: POST /api/v1/jobs (XOR, 413, TLP gate, UUID storage) + GET /jobs/{jobId}."""

from __future__ import annotations

import hashlib
import uuid
from pathlib import Path

import pytest
from conftest import CORPUS_DIR
from fastapi.testclient import TestClient

from src.core.config import Settings
from src.persistence.db import Database
from src.persistence.jobs import get_job, insert_job
from src.persistence.volumes import job_upload_dir


def test_create_job_from_file_returns_202_and_stores_uuid_named_upload(
    client: TestClient, db: Database, settings: Settings
) -> None:
    data = (CORPUS_DIR / "06_cisa_linux_softether.md").read_bytes()
    response = client.post(
        "/api/v1/jobs",
        files={"file": ("../../etc/softether report.md", data, "text/markdown")},
        data={"tlp": "TLP:GREEN"},
    )
    assert response.status_code == 202
    body = response.json()
    job_id = body["id"]
    uuid.UUID(job_id)
    assert response.headers["location"] == f"/api/v1/jobs/{job_id}"
    assert body["status"] == "QUEUED"
    assert body["current_stage"] == "queue"
    assert body["progress_pct"] == 0
    assert body["tlp"] == "TLP:GREEN"
    assert body["attempt_count"] == 1
    assert body["source_filename"] == "softether report.md"
    assert body["created_at"].endswith("Z")

    job = get_job(db, job_id)
    assert job is not None
    assert job["source_sha256"] == hashlib.sha256(data).hexdigest()
    stored = Path(job["source_path"])
    assert stored.parent == job_upload_dir(settings, job_id)
    assert stored.suffix == ".md"
    uuid.UUID(stored.stem)
    assert stored.read_bytes() == data


def test_create_job_from_raw_text(client: TestClient, db: Database) -> None:
    response = client.post(
        "/api/v1/jobs", data={"raw_text": "Actor used PowerShell [T1059.001]."}
    )
    assert response.status_code == 202
    job = get_job(db, response.json()["id"])
    assert job is not None
    assert job["source_filename"] == "pasted-text.txt"
    assert Path(job["source_path"]).suffix == ".txt"
    assert job["tlp"] == "TLP:CLEAR"


def test_create_job_from_multipart_raw_text(client: TestClient) -> None:
    response = client.post(
        "/api/v1/jobs",
        files={"raw_text": (None, "Beacon to 5.199.168[.]24"), "tlp": (None, "TLP:GREEN")},
    )
    assert response.status_code == 202
    assert response.json()["tlp"] == "TLP:GREEN"


@pytest.mark.parametrize(
    ("files", "data"),
    [
        ({"file": ("a.txt", b"hello", "text/plain")}, {"raw_text": "hello"}),
        (None, {"tlp": "TLP:CLEAR"}),
        (None, {"raw_text": "   "}),
    ],
    ids=["both", "neither", "blank-text"],
)
def test_xor_file_raw_text_violations_return_422(
    client: TestClient, files: dict | None, data: dict
) -> None:
    response = client.post("/api/v1/jobs", files=files, data=data)
    assert response.status_code == 422
    assert response.json()["type"] == "urn:cti-pipeline:error:validation-error"
    assert response.headers["content-type"].startswith("application/problem+json")


def test_default_limit_is_contractual_20_mb(settings: Settings) -> None:
    assert settings.max_upload_bytes == 20_971_520


@pytest.fixture()
def small_limit(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> int:
    monkeypatch.setattr(client.app.state.settings, "max_upload_bytes", 4096)
    return 4096


def test_oversized_upload_returns_413(client: TestClient, small_limit: int) -> None:
    payload = b"a" * (small_limit + 1)
    response = client.post(
        "/api/v1/jobs", files={"file": ("big.txt", payload, "text/plain")}
    )
    assert response.status_code == 413
    assert response.json()["type"] == "urn:cti-pipeline:error:payload-too-large"


def test_upload_at_exact_limit_is_accepted(client: TestClient, small_limit: int) -> None:
    payload = b"a" * small_limit
    response = client.post(
        "/api/v1/jobs", files={"file": ("edge.txt", payload, "text/plain")}
    )
    assert response.status_code == 202


def test_oversized_raw_text_returns_413(client: TestClient, small_limit: int) -> None:
    response = client.post("/api/v1/jobs", data={"raw_text": "a" * (small_limit + 1)})
    assert response.status_code == 413


def test_oversized_upload_rejected_by_content_length_precheck(
    client: TestClient, small_limit: int
) -> None:
    payload = b"a" * (small_limit + 2 * 1_048_576)
    response = client.post(
        "/api/v1/jobs", files={"file": ("big.txt", payload, "text/plain")}
    )
    assert response.status_code == 413


def test_unsupported_extension_returns_422(client: TestClient) -> None:
    response = client.post(
        "/api/v1/jobs", files={"file": ("malware.exe", b"MZ\x90\x00", "application/octet-stream")}
    )
    assert response.status_code == 422
    assert "Formato no soportado" in response.json()["detail"]


def test_empty_file_returns_422(client: TestClient) -> None:
    response = client.post("/api/v1/jobs", files={"file": ("empty.txt", b"", "text/plain")})
    assert response.status_code == 422


def test_invalid_tlp_and_boolean_return_422(client: TestClient) -> None:
    assert client.post(
        "/api/v1/jobs", data={"raw_text": "x", "tlp": "TLP:WHITE"}
    ).status_code == 422
    assert client.post(
        "/api/v1/jobs", data={"raw_text": "x", "confirm_external_llm": "maybe"}
    ).status_code == 422


def test_unknown_llm_provider_returns_422(client: TestClient) -> None:
    response = client.post("/api/v1/jobs", data={"raw_text": "x", "llm_provider": "openai"})
    assert response.status_code == 422


def test_non_multipart_body_returns_422(client: TestClient) -> None:
    response = client.post("/api/v1/jobs", json={"raw_text": "x"})
    assert response.status_code == 422


# BDD (HU-04): Bloqueo TLP:AMBER con LLM externo sin confirmación explícita
@pytest.mark.parametrize("tlp", ["TLP:AMBER", "TLP:AMBER+STRICT", "TLP:RED"])
def test_restricted_tlp_with_external_llm_requires_confirmation(
    client: TestClient, db: Database, tlp: str
) -> None:
    response = client.post(
        "/api/v1/jobs",
        data={"raw_text": "sensitive", "tlp": tlp, "confirm_external_llm": "false"},
    )
    assert response.status_code == 422
    assert response.json()["type"] == "urn:cti-pipeline:error:tlp-external-llm-blocked"
    assert db.execute("SELECT COUNT(*) AS c FROM jobs").fetchone()["c"] == 0


def test_restricted_tlp_accepted_with_confirmation(client: TestClient) -> None:
    response = client.post(
        "/api/v1/jobs",
        data={"raw_text": "sensitive", "tlp": "TLP:AMBER", "confirm_external_llm": "true"},
    )
    assert response.status_code == 202
    assert response.json()["tlp"] == "TLP:AMBER"


def test_restricted_tlp_allowed_in_local_llm_mode(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(client.app.state.settings, "llm_mode", "local")
    response = client.post("/api/v1/jobs", data={"raw_text": "sensitive", "tlp": "TLP:RED"})
    assert response.status_code == 202


def test_get_job_detail(client: TestClient) -> None:
    created = client.post("/api/v1/jobs", data={"raw_text": "report body"}).json()
    response = client.get(f"/api/v1/jobs/{created['id']}")
    assert response.status_code == 200
    body = response.json()
    assert body["id"] == created["id"]
    assert body["source_sha256"] == hashlib.sha256(b"report body").hexdigest()
    assert body["llm_provider"] == "nvidia"
    assert body["llm_model"]
    assert body["cache_hit"] is False
    assert body["iocs_count"] == body["ttps_count"] == body["rules_count"] == 0
    assert body["error_message"] is None


def test_get_job_detail_counts_children(client: TestClient, db: Database) -> None:
    job_id = str(uuid.uuid4())
    insert_job(db, job_id=job_id, status="READY_FOR_REVIEW", current_stage="module3_review")
    db.execute(
        "INSERT INTO extracted_iocs (id, job_id, ioc_type, value_raw) VALUES (?, ?, 'md5', ?)",
        (str(uuid.uuid4()), job_id, "a" * 32),
    )
    body = client.get(f"/api/v1/jobs/{job_id}").json()
    assert body["iocs_count"] == 1
    assert body["attempt_count"] == 1


@pytest.mark.parametrize("job_id", [str(uuid.uuid4()), "not-a-uuid"])
def test_get_job_detail_not_found(client: TestClient, job_id: str) -> None:
    response = client.get(f"/api/v1/jobs/{job_id}")
    assert response.status_code == 404
    assert response.json()["type"] == "urn:cti-pipeline:error:job-not-found"
