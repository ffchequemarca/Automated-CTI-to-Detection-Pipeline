"""Typed SSE stream (HU-13B): stage_update on a real transition, 404, no report text."""

from __future__ import annotations

import json
import threading
import time
import uuid
from typing import Any

from conftest import claim, queue_job
from fastapi.testclient import TestClient

from src.core.config import Settings
from src.persistence.db import Database
from src.persistence.jobs import LeasedJobTracker


def _frames(text: str) -> list[dict[str, Any]]:
    frames: list[dict[str, Any]] = []
    current: dict[str, Any] = {}
    for line in text.splitlines():
        if line.startswith("event:"):
            current["event"] = line.split(":", 1)[1].strip()
        elif line.startswith("data:"):
            current["data"] = json.loads(line.split(":", 1)[1].strip())
        elif line == "" and current:
            frames.append(current)
            current = {}
    return frames


def _tracker(db: Database, settings: Settings) -> tuple[str, LeasedJobTracker]:
    job_id = queue_job(db, settings, b"beacon report\n", ".txt")
    claimed = claim(db)
    tracker = LeasedJobTracker(
        db, job_id, claimed["worker_id"], ("INGESTING", "module1_ingestion", 15)
    )
    return job_id, tracker


def test_transition_emits_stage_update(
    client: TestClient, db: Database, settings: Settings
) -> None:
    job_id, tracker = _tracker(db, settings)
    tracker.advance("EXTRACTING_CTI", "module1_extraction", 35)
    snapshot_seen = threading.Event()

    def advance() -> None:
        assert snapshot_seen.wait(5)
        tracker.advance("GENERATING_RULES", "module2_generation", 60)

    threading.Thread(target=advance, daemon=True).start()
    chunks: list[str] = []
    deadline = time.monotonic() + 5
    with client.stream("GET", f"/api/v1/jobs/{job_id}/events") as response:
        assert response.status_code == 200
        assert response.headers["content-type"].startswith("text/event-stream")
        assert response.headers["cache-control"] == "no-cache"
        assert response.headers["x-accel-buffering"] == "no"
        for chunk in response.iter_text():
            chunks.append(chunk)
            body = "".join(chunks)
            if "EXTRACTING_CTI" in body:
                snapshot_seen.set()
            if "GENERATING_RULES" in body:
                break
            if time.monotonic() > deadline:
                break

    frames = _frames("".join(chunks))
    assert frames[0]["event"] == "stage_update"
    assert frames[0]["data"]["status"] == "EXTRACTING_CTI"
    generated = next(frame for frame in frames if frame["data"]["status"] == "GENERATING_RULES")
    assert generated["event"] == "stage_update"
    assert generated["data"]["job_id"] == job_id
    assert generated["data"]["stage"] == "module2_generation"
    assert generated["data"]["progress_pct"] == 60
    assert generated["data"]["timestamp"].endswith("Z")
    assert sum(1 for frame in frames if frame["data"]["status"] == "EXTRACTING_CTI") == 1


def test_lease_renew_does_not_publish(
    db: Database, settings: Settings, monkeypatch: Any
) -> None:
    published: list[str] = []

    def record(**kwargs: Any) -> None:
        published.append(kwargs["status"])

    monkeypatch.setattr("src.persistence.jobs.publish_job_state", record)
    _job_id, tracker = _tracker(db, settings)
    tracker.advance("EXTRACTING_CTI", "module1_extraction", 35)
    published.clear()
    tracker.renew()
    assert published == []
    tracker.advance("GENERATING_RULES", "module2_generation", 60)
    assert published == ["GENERATING_RULES"]


def test_unknown_job_is_404(client: TestClient) -> None:
    missing = client.get(f"/api/v1/jobs/{uuid.uuid4()}/events")
    assert missing.status_code == 404
    assert missing.json()["type"] == "urn:cti-pipeline:error:job-not-found"
    invalid = client.get("/api/v1/jobs/not-a-uuid/events")
    assert invalid.status_code == 404


def test_job_error_does_not_echo_the_report(
    client: TestClient, db: Database, settings: Settings
) -> None:
    secret = "UNIQUE-REPORT-SENTENCE-XYZ"
    job_id = queue_job(db, settings, secret.encode(), ".txt")
    claimed = claim(db)
    tracker = LeasedJobTracker(
        db, job_id, claimed["worker_id"], ("INGESTING", "module1_ingestion", 15)
    )
    assert tracker.fail("Error de comunicación con NVIDIA API: ReadTimeout")

    with client.stream("GET", f"/api/v1/jobs/{job_id}/events") as response:
        body = "".join(response.iter_text())

    assert secret not in body
    frames = _frames(body)
    assert frames[0]["event"] == "job_error"
    assert frames[0]["data"]["message"] == "Error de comunicación con NVIDIA API: ReadTimeout"
    assert frames[0]["data"]["status"] == "FAILED"
