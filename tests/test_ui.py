"""Local UI (Doc F P1-P5, HU-08..HU-11): CSP-safe pages and HTMX fragments."""

from __future__ import annotations

import re
import uuid
from pathlib import Path
from typing import Any

import pytest
from conftest import CORPUS_DIR, YARA_RULE, queue_job, review_job
from fastapi.testclient import TestClient

from src.core.config import Settings
from src.module3_export.pipeline import run_export
from src.persistence.db import Database
from src.persistence.jobs import get_job, insert_job
from src.workers.claim import claim_next_export

HX = {"HX-Request": "true"}
REPORT = CORPUS_DIR / "07_adversarial_prompt_injection.txt"
INLINE_SCRIPT = re.compile(r"<script(?![^>]*\bsrc=)[^>]*>", re.IGNORECASE)
INLINE_HANDLER = re.compile(r"\son[a-z]+\s*=", re.IGNORECASE)
POLLING = 'hx-trigger="every 2s"'
XSS = '"><img src=x onerror=alert(1)>'


@pytest.fixture()
def job_id(db: Database, settings: Settings, mini_catalog: Path) -> str:
    return review_job(db, settings)


def _rules(client: TestClient, job_id: str) -> dict[str, dict[str, Any]]:
    return {r["rule_type"]: r for r in client.get(f"/api/v1/jobs/{job_id}/rules").json()["rules"]}


def _set_status(db: Database, job_id: str, status: str, **fields: Any) -> None:
    assignments = ", ".join(["status = :status", *(f"{k} = :{k}" for k in fields)])
    with db.immediate_transaction() as conn:
        conn.execute(f"UPDATE jobs SET {assignments} WHERE id = :id",  # nosec B608
                     {"status": status, "id": job_id, **fields})


def _assert_csp_safe(response: Any) -> None:
    assert response.status_code == 200
    assert "script-src 'self'" in response.headers["content-security-policy"]
    assert "unsafe-inline" not in response.headers["content-security-policy"]
    html = response.text
    assert "style=" not in html
    assert "<style" not in html
    assert not INLINE_SCRIPT.search(html)
    assert not INLINE_HANDLER.search(html)


def test_all_screens_render_csp_safe(client: TestClient, job_id: str) -> None:
    for url in ("/", f"/jobs/{job_id}", f"/jobs/{job_id}/cti", f"/jobs/{job_id}/rules",
                f"/jobs/{job_id}/exports"):
        response = client.get(url)
        _assert_csp_safe(response)
        assert '<script src="/static/js/htmx.min.js" defer></script>' in response.text
        assert '"allowEval":false' in response.text
        assert '"includeIndicatorStyles":false' in response.text


def test_static_assets_are_served_locally(client: TestClient) -> None:
    for path, media in (("/static/js/htmx.min.js", "javascript"), ("/static/js/app.js", "javascript"),
                        ("/static/css/app.css", "text/css")):
        response = client.get(path)
        assert response.status_code == 200 and media in response.headers["content-type"]
    css = client.get("/static/css/app.css").text
    assert "--coffee: #2b2118" in css and "--copper: #a8763e" in css


def test_header_shows_health(client: TestClient) -> None:
    html = client.get("/").text

    assert "127.0.0.1" in html
    assert "LLM: nvidia (Externo)" in html
    assert 'data-llm-mode="external"' in html
    assert 'id="tlp-dialog"' in html


def test_unknown_job_page_is_404(client: TestClient) -> None:
    response = client.get(f"/jobs/{uuid.uuid4()}")

    assert response.status_code == 404
    assert "Trabajo no encontrado" in response.text


# --- P1 -----------------------------------------------------------------------------------


def test_history_paginates_and_shows_rule_counts(
    client: TestClient, db: Database, job_id: str
) -> None:
    for index in range(24):
        insert_job(db, status="FAILED", source_filename=f"old-{index}.txt",
                   created_at=f"2026-01-01 00:{index:02d}:00")

    first = client.get("/ui/jobs").text
    second = client.get("/ui/jobs", params={"offset": 20}).text
    failed = client.get("/ui/jobs", params={"status": "FAILED"}).text

    assert "Mostrando 1–20 de 25 trabajos" in first and "Página 1 de 2" in first
    assert "1S / 1Y" in first and "report.txt" in first
    assert "Mostrando 21–25 de 25 trabajos" in second
    assert "report.txt" not in failed and "de 24 trabajos" in failed
    assert failed.count(">Retry</button>") == 20


def test_ui_form_creates_job_and_redirects(client: TestClient, db: Database) -> None:
    response = client.post(
        "/ui/jobs", headers=HX,
        data={"raw_text": "APT used T1059.001 via powershell.", "tlp": "TLP:GREEN",
              "generate_sigma": ["false", "true"], "generate_yara": "false",
              "confirm_external_llm": "false", "source_mode": "text"},
    )

    assert response.status_code == 200
    location = response.headers["hx-redirect"]
    job = get_job(db, location.rsplit("/", 1)[-1])
    assert job is not None and job["status"] == "QUEUED" and job["tlp"] == "TLP:GREEN"
    assert (job["generate_sigma"], job["generate_yara"]) == (1, 0)


def test_ui_form_without_htmx_redirects_303(client: TestClient) -> None:
    response = client.post("/ui/jobs", data={"raw_text": "report text"}, follow_redirects=False)

    assert response.status_code == 303
    assert response.headers["location"].startswith("/jobs/")


def test_ui_form_tlp_gate_renders_message(client: TestClient, db: Database) -> None:
    fragment = client.post("/ui/jobs", headers=HX,
                           data={"raw_text": "secret", "tlp": "TLP:RED",
                                 "confirm_external_llm": "false"})
    page = client.post("/ui/jobs", data={"raw_text": "secret", "tlp": "TLP:RED"})
    confirmed = client.post("/ui/jobs", headers=HX,
                            data={"raw_text": "secret", "tlp": "TLP:RED",
                                  "confirm_external_llm": "true"})

    assert fragment.status_code == 200 and "Envío a LLM externo bloqueado por TLP" in fragment.text
    assert page.status_code == 422 and "Envío a LLM externo bloqueado por TLP" in page.text
    assert "hx-redirect" in confirmed.headers
    assert db.execute("SELECT COUNT(*) FROM jobs").fetchone()[0] == 1


def test_ui_form_requires_exactly_one_source(client: TestClient) -> None:
    response = client.post("/ui/jobs", headers=HX, data={"raw_text": "  "})

    assert "Debe enviarse exactamente uno de file o raw_text." in response.text


def test_retry_button_requeues_failed_job(client: TestClient, db: Database, settings: Settings) -> None:
    job_id = queue_job(db, settings, REPORT, ".txt", status="FAILED", error_message="boom")

    page = client.get(f"/jobs/{job_id}").text
    response = client.post(f"/ui/jobs/{job_id}/retry", headers=HX)

    assert "Reintentar trabajo" in page and "boom" in page
    assert response.headers["hx-redirect"] == f"/jobs/{job_id}"
    job = get_job(db, job_id)
    assert (job["status"], job["attempt_count"]) == ("QUEUED", 2)


def test_retry_button_on_non_retryable_job_shows_message(client: TestClient, job_id: str) -> None:
    response = client.post(f"/ui/jobs/{job_id}/retry", headers=HX)

    assert response.status_code == 200
    assert "Trabajo no reintentable" in response.text


def test_delete_refreshes_history(client: TestClient, db: Database, settings: Settings) -> None:
    done = queue_job(db, settings, REPORT, ".txt", status="COMPLETED")
    active = queue_job(db, settings, REPORT, ".txt", status="INGESTING")

    deleted = client.post(f"/ui/jobs/{done}/delete", headers=HX)
    blocked = client.post(f"/ui/jobs/{active}/delete", headers=HX)

    assert 'id="job-history"' in deleted.text and "Trabajo eliminado" in deleted.text
    assert get_job(db, done) is None
    assert "Trabajo en etapa activa" in blocked.text and get_job(db, active) is not None
    assert 'hx-confirm="¿Eliminar' in client.get("/").text


# --- P2 -----------------------------------------------------------------------------------


def test_progress_fragment_polls_until_terminal_state(
    client: TestClient, db: Database, settings: Settings, job_id: str
) -> None:
    queued = queue_job(db, settings, REPORT, ".txt")

    active = client.get(f"/ui/jobs/{queued}/status").text
    ready = client.get(f"/ui/jobs/{job_id}/status").text
    _set_status(db, queued, "FAILED", error_message="LLM timeout")
    failed = client.get(f"/ui/jobs/{queued}/status").text

    assert POLLING in active and f'hx-get="/ui/jobs/{queued}/status"' in active
    assert 'aria-disabled="true"' in active
    assert POLLING not in ready
    assert f'href="/jobs/{job_id}/cti"' in ready and "Listo para revisión HITL" in ready
    assert POLLING not in failed
    assert "LLM timeout" in failed and "Reintentar trabajo" in failed


# --- P3 -----------------------------------------------------------------------------------


def test_cti_explorer_defangs_iocs_and_flags_invalid_ttps(client: TestClient, job_id: str) -> None:
    html = client.get(f"/jobs/{job_id}/cti").text

    assert '<code class="ioc-value">beacon[.]adv-test[.]example</code>' in html
    assert 'data-copy="beacon.adv-test.example"' in html
    assert ">beacon.adv-test.example<" not in html
    assert not re.search(r"<a[^>]+href=\"[^\"]*beacon", html)
    assert "T9999" in html and "[!]" in html


def test_evidence_fragment_links_rules(client: TestClient, job_id: str) -> None:
    ttps = client.get(f"/api/v1/jobs/{job_id}/cti").json()["ttps"]
    ttp = next(t for t in ttps if t["attack_id"] == "T1059.001")
    (rule_id,) = ttp["linked_rule_ids"]

    html = client.get(f"/ui/jobs/{job_id}/cti/ttps/{ttp['id']}").text

    assert 'id="evidence"' in html and "T1059.001" in html
    assert f'href="/jobs/{job_id}/rules?rule={rule_id}"' in html


def test_cti_content_is_escaped(client: TestClient, db: Database, job_id: str) -> None:
    with db.immediate_transaction() as conn:
        conn.execute(
            "INSERT INTO extracted_iocs (id, job_id, ioc_type, value_raw, value_defanged, "
            "source_excerpt) VALUES (?, ?, 'url', ?, ?, ?)",
            (str(uuid.uuid4()), job_id, XSS, XSS, "<script>alert(2)</script>"),
        )

    html = client.get(f"/jobs/{job_id}/cti").text

    assert "<img src=x" not in html and "<script>alert" not in html
    assert "&lt;img src=x onerror=alert(1)&gt;" in html
    assert "&lt;script&gt;alert(2)&lt;/script&gt;" in html


def test_cti_not_ready_notice(client: TestClient, db: Database, settings: Settings) -> None:
    queued = queue_job(db, settings, REPORT, ".txt")

    assert "Resultados CTI no disponibles" in client.get(f"/jobs/{queued}/cti").text


# --- P4 -----------------------------------------------------------------------------------


def test_hitl_approve_valid_rule(client: TestClient, job_id: str) -> None:
    sigma = _rules(client, job_id)["sigma"]

    html = client.post(f"/ui/jobs/{job_id}/rules/{sigma['id']}", headers=HX,
                       data={"action": "approve",
                             "content": sigma["content"].replace("\n", "\r\n")}).text

    assert 'id="rule-workspace"' in html and "Regla aprobada" in html
    assert _rules(client, job_id)["sigma"]["status"] == "approved"
    assert "\r" not in _rules(client, job_id)["sigma"]["content"]


def test_hitl_approve_invalid_rule_keeps_draft(client: TestClient, job_id: str) -> None:
    yara = _rules(client, job_id)["yara"]
    edited = yara["content"].replace("adv_broken", "adv_edited")

    html = client.post(f"/ui/jobs/{job_id}/rules/{yara['id']}", headers=HX,
                       data={"action": "approve", "content": edited}).text

    assert "La regla no puede aprobarse" in html
    assert "rule adv_edited" in html
    assert _rules(client, job_id)["yara"]["status"] == "invalid"


def test_hitl_revalidate_and_reject(client: TestClient, job_id: str) -> None:
    yara = _rules(client, job_id)["yara"]
    url = f"/ui/jobs/{job_id}/rules/{yara['id']}"

    revalidated = client.post(url, headers=HX, data={"action": "revalidate", "content": YARA_RULE})
    rejected = client.post(url, headers=HX, data={"action": "reject", "content": YARA_RULE})
    invalid = client.post(url, headers=HX, data={"action": "publish", "content": YARA_RULE})

    assert "Regla revalidada" in revalidated.text and "Estado: valid" in revalidated.text
    assert "Regla rechazada" in rejected.text
    assert _rules(client, job_id)["yara"]["status"] == "rejected"
    assert "Acción inválida" in invalid.text


def test_hitl_filters_by_rule_type(client: TestClient, job_id: str) -> None:
    html = client.get(f"/jobs/{job_id}/rules", params={"type": "yara"}).text

    assert "Yara: adv_broken" in html and "Sigma: Encoded PowerShell" not in html
    assert "Reglas (1 Sigma, 1 YARA)" in html


def test_hitl_is_read_only_while_exporting(client: TestClient, db: Database, job_id: str) -> None:
    sigma = _rules(client, job_id)["sigma"]
    _set_status(db, job_id, "EXPORTING")

    page = client.get(f"/jobs/{job_id}/rules").text
    action = client.post(f"/ui/jobs/{job_id}/rules/{sigma['id']}", headers=HX,
                         data={"action": "approve", "content": sigma["content"]}).text

    assert "Edición bloqueada: exportación en curso (EXPORTING)" in page
    assert re.search(r"<textarea[^>]*\sreadonly", page)
    assert page.count('value="approve" disabled') == 1
    assert "Edición bloqueada por exportación" in action
    assert _rules(client, job_id)["sigma"]["status"] == "valid"


# --- P5 -----------------------------------------------------------------------------------


def test_export_center_formats_and_zero_approved_warning(client: TestClient, job_id: str) -> None:
    html = client.get(f"/jobs/{job_id}/exports").text

    assert "No hay reglas aprobadas" in html
    for fmt in ("md", "json", "zip"):
        assert re.search(rf'value="{fmt}"(?: checked)?>', html), fmt
    for fmt in ("html", "pdf"):
        assert f'value="{fmt}" disabled>' in html
    assert "(v1.1)" in html
    assert '<input type="hidden" name="only_approved_rules" value="true">' in html


def test_export_center_polls_until_artifact_ready(
    client: TestClient, db: Database, settings: Settings, job_id: str
) -> None:
    queued = client.post(f"/ui/jobs/{job_id}/exports", headers=HX, data={"format": "md"}).text

    assert "Exportación encolada" in queued and POLLING in queued
    assert get_job(db, job_id)["status"] == "EXPORTING"
    assert "Ya hay una exportación activa" in client.post(
        f"/ui/jobs/{job_id}/exports", headers=HX, data={"format": "zip"}).text

    artifact = claim_next_export(db, "ui-export-worker")
    assert artifact is not None and run_export(db, settings, artifact) == "READY"
    ready = client.get(f"/ui/jobs/{job_id}/exports").text

    assert POLLING not in ready
    assert f'href="/api/v1/jobs/{job_id}/exports/{artifact["id"]}/download"' in ready
    assert "COMPLETED" in client.get(f"/jobs/{job_id}/exports").text


def test_export_center_rejects_unsupported_and_policy_override(
    client: TestClient, job_id: str
) -> None:
    pdf = client.post(f"/ui/jobs/{job_id}/exports", headers=HX, data={"format": "pdf"}).text
    override = client.post(f"/ui/jobs/{job_id}/exports", headers=HX,
                           data={"format": "md", "only_approved_rules": "false"}).text

    assert "Formato de exportación no soportado" in pdf
    assert "only_approved_rules debe ser true" in override
