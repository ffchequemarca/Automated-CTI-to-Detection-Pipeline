"""GET /api/v1/jobs: paginated history (RF-015, Doc F P1)."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from src.persistence.db import Database
from src.persistence.jobs import insert_job


def _seed(db: Database, count: int, status: str = "READY_FOR_REVIEW") -> list[str]:
    ids = []
    for index in range(count):
        job = insert_job(
            db,
            status=status,
            source_filename=f"report-{status}-{index:02d}.txt",
            created_at=f"2026-11-01 10:{index:02d}:00",
            attempt_count=1,
        )
        ids.append(job["id"])
    return ids


def test_default_page_is_20_newest_first(client: TestClient, db: Database) -> None:
    ids = _seed(db, 25)

    body = client.get("/api/v1/jobs").json()

    assert (body["total"], body["limit"], body["offset"]) == (25, 20, 0)
    assert [item["id"] for item in body["items"]] == list(reversed(ids))[:20]
    assert body["items"][0]["created_at"] == "2026-11-01T10:24:00Z"


def test_second_page_and_total(client: TestClient, db: Database) -> None:
    ids = _seed(db, 25)

    body = client.get("/api/v1/jobs", params={"limit": 20, "offset": 20}).json()

    assert body["total"] == 25
    assert [item["id"] for item in body["items"]] == list(reversed(ids))[20:]


def test_status_filter_counts_only_matching(client: TestClient, db: Database) -> None:
    _seed(db, 3, status="FAILED")
    _seed(db, 4, status="COMPLETED")

    body = client.get("/api/v1/jobs", params={"status": "FAILED"}).json()

    assert body["total"] == 3
    assert {item["status"] for item in body["items"]} == {"FAILED"}


def test_empty_history(client: TestClient) -> None:
    assert client.get("/api/v1/jobs").json() == {"total": 0, "limit": 20, "offset": 0, "items": []}


@pytest.mark.parametrize(
    "params",
    [{"status": "DONE"}, {"limit": 0}, {"limit": 101}, {"offset": -1}, {"limit": "abc"}],
)
def test_invalid_query_is_422(client: TestClient, params: dict[str, object]) -> None:
    response = client.get("/api/v1/jobs", params=params)

    assert response.status_code == 422
    assert response.headers["content-type"].startswith("application/problem+json")
    assert response.json()["type"] == "urn:cti-pipeline:error:validation-error"
