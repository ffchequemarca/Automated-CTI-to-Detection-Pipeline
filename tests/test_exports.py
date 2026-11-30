"""Exports: GET/POST /jobs/{jobId}/exports, download and the export worker (HU-10, QA-49/50)."""

from __future__ import annotations

import io
import json
import uuid
import zipfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest
from conftest import SIGMA_RULE, review_job, review_llm, rules_json
from fastapi.testclient import TestClient

from src.core.config import Settings
from src.module3_export.pipeline import run_export
from src.persistence.db import Database
from src.persistence.jobs import get_job
from src.persistence.volumes import job_exports_dir, job_rules_dir
from src.workers.claim import claim_next_export, recover_expired_leases

THREE_SIGMA = rules_json(
    *((f"PS variant {n}", ["T1059.001"], SIGMA_RULE.replace(
        "Encoded PowerShell Download Cradle", f"Encoded PowerShell Variant {n}")) for n in (1, 2, 3))
)


@pytest.fixture()
def job_id(db: Database, settings: Settings, mini_catalog: Path) -> str:
    """READY_FOR_REVIEW job with 3 valid Sigma rules and 1 invalid YARA rule."""
    return review_job(db, settings, review_llm(sigma=THREE_SIGMA))


def _rules(client: TestClient, job_id: str) -> list[dict[str, Any]]:
    return client.get(f"/api/v1/jobs/{job_id}/rules").json()["rules"]


def _review(client: TestClient, job_id: str, *, approve: int) -> list[dict[str, Any]]:
    """Approve the first ``approve`` Sigma rules and reject the YARA rule."""
    sigma = [r for r in _rules(client, job_id) if r["rule_type"] == "sigma"]
    for rule in sigma[:approve]:
        assert client.patch(f"/api/v1/jobs/{job_id}/rules/{rule['id']}",
                            json={"status": "approved"}).status_code == 200
    yara = next(r for r in _rules(client, job_id) if r["rule_type"] == "yara")
    client.patch(f"/api/v1/jobs/{job_id}/rules/{yara['id']}", json={"status": "rejected"})
    return sigma[:approve]


def _post(client: TestClient, job_id: str, body: Any) -> Any:
    return client.post(f"/api/v1/jobs/{job_id}/exports", json=body)


def _work(db: Database, settings: Settings) -> str:
    artifact = claim_next_export(db, "export-worker")
    assert artifact is not None
    return run_export(db, settings, artifact)


def _export(client: TestClient, db: Database, settings: Settings, job_id: str, fmt: str) -> bytes:
    created = _post(client, job_id, {"format": fmt, "only_approved_rules": True}).json()
    assert _work(db, settings) == "READY"
    download = client.get(f"/api/v1/jobs/{job_id}/exports/{created['id']}/download")
    assert download.status_code == 200
    return download.content


# BDD (HU-10): Reconstrucción del historial de exportaciones tras recarga y filtro de aprobadas
def test_zip_contains_only_approved_rules_and_history_survives_reload(
    client: TestClient, db: Database, settings: Settings, job_id: str
) -> None:
    approved = _review(client, job_id, approve=3)

    response = _post(client, job_id, {"format": "zip", "only_approved_rules": True})
    assert response.status_code == 202
    assert response.headers["location"] == f"/api/v1/jobs/{job_id}/exports"
    artifact = response.json()
    assert (artifact["format"], artifact["status"], artifact["download_url"]) == (
        "zip", "QUEUED", None)
    assert get_job(db, job_id)["status"] == "EXPORTING"

    assert _work(db, settings) == "READY"
    job = get_job(db, job_id)
    assert (job["status"], job["current_stage"], job["progress_pct"]) == (
        "COMPLETED", "module3_export", 100)

    listed = client.get(f"/api/v1/jobs/{job_id}/exports").json()
    assert listed["job_id"] == job_id
    (ready,) = listed["exports"]
    assert ready["status"] == "READY"
    assert ready["download_url"] == f"/api/v1/jobs/{job_id}/exports/{artifact['id']}/download"

    download = client.get(ready["download_url"])
    assert download.headers["content-type"] == "application/zip"
    assert f"reporte-cti-{artifact['id'][:8]}.zip" in download.headers["content-disposition"]
    with zipfile.ZipFile(io.BytesIO(download.content)) as archive:
        rule_files = sorted(n for n in archive.namelist() if n.startswith(("sigma/", "yara/")))
        manifest = json.loads(archive.read("manifest.json"))
        assert len(rule_files) == 3 and all(n.startswith("sigma/") for n in rule_files)
        assert {r["id"] for r in manifest["rules"]} == {r["id"] for r in approved}
        assert all(archive.read(n).decode() for n in rule_files)
        assert "report.md" in archive.namelist()

    pdf = _post(client, job_id, {"format": "pdf", "only_approved_rules": True})
    assert pdf.status_code == 409
    assert pdf.json()["type"] == "urn:cti-pipeline:error:unsupported-format"


def test_html_is_unsupported_in_mvp(client: TestClient, job_id: str) -> None:
    response = _post(client, job_id, {"format": "html"})

    assert response.status_code == 409
    assert response.json()["type"] == "urn:cti-pipeline:error:unsupported-format"


def test_markdown_content_defangs_iocs_and_lists_approved_rules(
    client: TestClient, db: Database, settings: Settings, job_id: str
) -> None:
    _review(client, job_id, approve=1)

    markdown = _export(client, db, settings, job_id, "md").decode("utf-8")

    assert markdown.startswith("# Reporte CTI: report.txt")
    assert "beacon[.]adv-test[.]example" in markdown
    assert "beacon.adv-test.example" not in markdown
    assert "| T9999 |" in markdown and "no (excluido de reglas)" in markdown
    assert "## Reglas aprobadas (1)" in markdown
    assert "```yaml\ntitle: Encoded PowerShell Variant" in markdown


def test_json_content_has_export_document(
    client: TestClient, db: Database, settings: Settings, job_id: str
) -> None:
    approved = _review(client, job_id, approve=2)

    document = json.loads(_export(client, db, settings, job_id, "json"))

    assert document["export_version"] == "1.0"
    assert document["only_approved_rules"] is True
    assert document["job"]["id"] == job_id and "source_path" not in document["job"]
    assert {r["id"] for r in document["rules"]} == {r["id"] for r in approved}
    assert all(r["source_attack_ids"] == ["T1059.001"] for r in document["rules"])
    ioc = next(i for i in document["iocs"] if i["ioc_type"] == "domain")
    assert (ioc["value_raw"], ioc["value_defanged"]) == (
        "beacon.adv-test.example", "beacon[.]adv-test[.]example")
    assert {t["attack_id"] for t in document["ttps"]} >= {"T1059.001", "T1105", "T9999"}


def test_export_with_zero_approved_rules_carries_cti_only(
    client: TestClient, db: Database, settings: Settings, job_id: str
) -> None:
    with zipfile.ZipFile(io.BytesIO(_export(client, db, settings, job_id, "zip"))) as archive:
        assert sorted(archive.namelist()) == ["manifest.json", "report.md"]
        report = archive.read("report.md").decode("utf-8")
    assert "No hay reglas aprobadas en este trabajo." in report
    assert "beacon[.]adv-test[.]example" in report
    assert get_job(db, job_id)["status"] == "COMPLETED"


def test_completed_job_can_export_again_newest_first(
    client: TestClient, db: Database, settings: Settings, job_id: str
) -> None:
    _export(client, db, settings, job_id, "md")
    _export(client, db, settings, job_id, "json")

    formats = [a["format"] for a in client.get(f"/api/v1/jobs/{job_id}/exports").json()["exports"]]

    assert formats == ["json", "md"]
    assert len(list(job_exports_dir(settings, job_id).iterdir())) == 2


@pytest.mark.parametrize("status", ["GENERATING_RULES", "FAILED", "QUEUED"])
def test_export_outside_review_is_409_not_allowed(
    client: TestClient, db: Database, job_id: str, status: str
) -> None:
    with db.immediate_transaction() as conn:
        conn.execute("UPDATE jobs SET status = ? WHERE id = ?", (status, job_id))

    response = _post(client, job_id, {"format": "md"})

    assert response.status_code == 409
    assert response.json()["type"] == "urn:cti-pipeline:error:export-not-allowed"


def test_second_export_while_exporting_is_409_and_locks_job(
    client: TestClient, db: Database, job_id: str
) -> None:
    assert _post(client, job_id, {"format": "md"}).status_code == 202

    second = _post(client, job_id, {"format": "zip"})
    delete = client.delete(f"/api/v1/jobs/{job_id}")

    assert second.status_code == 409
    assert second.json()["type"] == "urn:cti-pipeline:error:export-in-progress"
    assert delete.status_code == 409
    assert len(client.get(f"/api/v1/jobs/{job_id}/exports").json()["exports"]) == 1


@pytest.mark.parametrize(
    "body",
    [
        {"format": "md", "only_approved_rules": False},
        {"format": "md", "only_approved_rules": "yes"},
        {"format": "docx"},
        {},
        ["md"],
    ],
)
def test_invalid_export_request_is_422(client: TestClient, job_id: str, body: Any) -> None:
    response = _post(client, job_id, body)

    assert response.status_code == 422
    assert response.json()["type"] == "urn:cti-pipeline:error:validation-error"


def test_download_before_ready_is_409(client: TestClient, job_id: str) -> None:
    export_id = _post(client, job_id, {"format": "md"}).json()["id"]

    response = client.get(f"/api/v1/jobs/{job_id}/exports/{export_id}/download")

    assert response.status_code == 409
    assert response.json()["type"] == "urn:cti-pipeline:error:export-not-ready"


def test_unknown_job_or_export_is_404(client: TestClient, job_id: str) -> None:
    unknown = str(uuid.uuid4())

    assert client.get(f"/api/v1/jobs/{unknown}/exports").status_code == 404
    assert _post(client, unknown, {"format": "md"}).json()["type"] == (
        "urn:cti-pipeline:error:job-not-found")
    missing = client.get(f"/api/v1/jobs/{job_id}/exports/{unknown}/download")
    assert missing.status_code == 404
    assert missing.json()["type"] == "urn:cti-pipeline:error:export-not-found"


def test_generation_failure_marks_artifact_failed_and_restores_job(
    client: TestClient, db: Database, settings: Settings, job_id: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from src.module3_export import pipeline

    def explode(_snapshot: Any) -> bytes:
        raise RuntimeError("secret report text")

    monkeypatch.setitem(pipeline.GENERATORS, "md", explode)
    _post(client, job_id, {"format": "md"})

    assert _work(db, settings) == "FAILED"

    (artifact,) = client.get(f"/api/v1/jobs/{job_id}/exports").json()["exports"]
    assert (artifact["status"], artifact["download_url"]) == ("FAILED", None)
    row = db.execute("SELECT error_message FROM export_artifacts").fetchone()
    assert "secret" not in (row["error_message"] or "")
    assert get_job(db, job_id)["status"] == "READY_FOR_REVIEW"


# BDD (HU-10): Recuperación export-only ante fallo o lease expirado en EXPORTING (QA-49, QA-50)
def test_expired_export_lease_fails_artifact_and_keeps_approved_rules(
    client: TestClient, db: Database, settings: Settings, job_id: str
) -> None:
    approved = _review(client, job_id, approve=3)
    _post(client, job_id, {"format": "zip"})
    artifact = claim_next_export(db, "export-worker-dead")
    assert artifact is not None
    stale = datetime.now(timezone.utc) - timedelta(seconds=settings.worker_lease_timeout_sec + 5)
    with db.immediate_transaction() as conn:
        conn.execute("UPDATE export_artifacts SET leased_at = ? WHERE id = ?",
                     (stale.strftime("%Y-%m-%d %H:%M:%S"), artifact["id"]))

    recover_expired_leases(db, settings)

    (listed,) = client.get(f"/api/v1/jobs/{job_id}/exports").json()["exports"]
    assert listed["status"] == "FAILED"
    job = get_job(db, job_id)
    assert (job["status"], job["current_stage"], job["progress_pct"]) == (
        "READY_FOR_REVIEW", "module3_review", 90)
    rules = {r["id"]: r for r in _rules(client, job_id)}
    assert all(rules[r["id"]]["status"] == "approved" for r in approved)
    assert all(rules[r["id"]]["content"] == r["content"] for r in approved)
    assert len(list(job_rules_dir(settings, job_id).iterdir())) == 4
    assert _work_lost(db, settings, artifact) == "INTERRUPTED"


# BDD (HU-13A): PDF aislado, HTML escapado y sin peticiones de red
def test_html_and_pdf_when_enabled(
    db: Database, settings: Settings, job_id: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    import sys
    import types

    from src.module3_export.generators import blocked_url_fetcher
    from src.web.app import create_app

    enabled = settings.model_copy(update={"enable_pdf_export": True})
    captured: dict[str, Any] = {}

    class _HTML:
        def __init__(self, *, string: str, url_fetcher: Any) -> None:
            captured["html"] = string
            captured["fetcher"] = url_fetcher

        def write_pdf(self) -> bytes:
            return b"%PDF-1.4 fake"

    module = types.ModuleType("weasyprint")
    module.HTML = _HTML  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "weasyprint", module)
    db.execute(
        "UPDATE extracted_ttps SET source_excerpt = ? WHERE job_id = ? AND attack_id = ?",
        ('<img src="https://evil.example/x">', job_id, "T1059.001"),
    )

    app = create_app(enabled, enable_workers=False)
    with TestClient(app) as client:
        page = client.get(f"/jobs/{job_id}/exports").text
        assert 'value="html" disabled>' not in page
        assert 'value="pdf" disabled>' not in page
        assert "html" in client.get("/api/v1/health").json()["enabled_export_formats"]
        _review(client, job_id, approve=1)

        html_body = _export(client, db, settings, job_id, "html").decode("utf-8")
        assert "&lt;img" in html_body
        assert "<img" not in html_body
        assert 'src="https://evil.example' not in html_body

        pdf = _export(client, db, settings, job_id, "pdf")

    assert pdf.startswith(b"%PDF")
    assert captured["fetcher"] is blocked_url_fetcher
    assert "&lt;img" in captured["html"]
    for url in (
        "https://evil.example/a.png",
        "http://evil.example/a",
        "file:///etc/passwd",
        "data:text/html,hi",
    ):
        with pytest.raises(ValueError, match="bloqueado"):
            blocked_url_fetcher(url)


def _work_lost(db: Database, settings: Settings, artifact: dict[str, Any]) -> str:
    """The dead worker waking up after recovery must not publish its artifact."""
    status = run_export(db, settings, artifact)
    assert not list(job_exports_dir(settings, artifact["job_id"]).glob("*.zip"))
    return status
