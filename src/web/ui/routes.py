"""
Local UI (Doc F P1-P5): server-rendered Jinja2 pages plus HTMX fragments.

The UI reads the persistence layer directly and reuses the API's shared operations
(``submit_job``, ``perform_*``), so validation and error semantics stay identical. Errors
from those operations are rendered inside the fragment with HTTP 200 for HTMX requests
(HTMX does not swap 4xx bodies); plain form posts get the full page with the real status.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from fastapi import APIRouter, Request, Response
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.templating import Jinja2Templates

from src.module1_cti.parsers import SUPPORTED_EXTENSIONS
from src.module3_export import MVP_EXPORT_FORMATS
from src.persistence.cti import get_cti_results
from src.persistence.exports import list_exports
from src.persistence.jobs import count_job_children, get_job, list_jobs
from src.persistence.rules import count_rules_by_type, list_rules
from src.web.problems import ProblemSpec
from src.web.routes.cti import CTI_NOT_READY_STATUSES
from src.web.routes.exports import EXPORT_FORMATS, export_payload, perform_create_export
from src.web.routes.health import health_snapshot
from src.web.routes.jobs import (
    DEFAULT_PAGE_SIZE,
    JOB_STATUSES,
    TLP_LEVELS,
    is_uuid,
    parse_job_list_query,
    perform_delete,
    perform_retry,
    submit_job,
)
from src.web.routes.rules import perform_rule_update

UI_DIR = Path(__file__).resolve().parent
STATIC_DIR = UI_DIR / "static"
templates = Jinja2Templates(directory=str(UI_DIR / "templates"))

router = APIRouter(include_in_schema=False)

ACTIVE_STATUSES: frozenset[str] = frozenset(
    {"QUEUED", "INGESTING", "EXTRACTING_CTI", "GENERATING_RULES", "VALIDATING_RULES"}
)
POLLING_STATUSES: frozenset[str] = ACTIVE_STATUSES | {"EXPORTING"}
RETRYABLE_STATUSES: frozenset[str] = frozenset({"FAILED", "INTERRUPTED"})
TABS_STATUSES: frozenset[str] = frozenset({"READY_FOR_REVIEW", "EXPORTING", "COMPLETED"})
EDITABLE_STATUSES: frozenset[str] = frozenset({"READY_FOR_REVIEW", "COMPLETED"})
EXPORT_ACTIVE: frozenset[str] = frozenset({"QUEUED", "PROCESSING"})

PIPELINE_STEPS: tuple[tuple[str, str], ...] = (
    ("module1_ingestion", "Ingesta"),
    ("module1_extraction", "Extracción CTI"),
    ("module2_generation", "Generación"),
    ("module2_validation", "Validación"),
    ("module3_review", "Revisión HITL"),
    ("module3_export", "Exportación"),
)
RULE_ACTIONS: dict[str, str | None] = {
    "revalidate": None,
    "approve": "approved",
    "reject": "rejected",
    "draft": "draft",
}
ACTION_MESSAGES: dict[str, str] = {
    "revalidate": "Regla revalidada",
    "approve": "Regla aprobada",
    "reject": "Regla rechazada",
    "draft": "Regla devuelta a borrador",
}
FORMAT_LABELS: dict[str, str] = {
    "md": "Markdown",
    "json": "JSON",
    "zip": "ZIP Reglas",
    "html": "HTML",
    "pdf": "PDF WeasyPrint",
}
FORMAT_CONTENTS: dict[str, str] = {
    "md": "Reporte técnico (.md)",
    "json": "CTI + reglas aprobadas (.json)",
    "zip": "Reglas aprobadas + manifest (.zip)",
}


def _tlp_class(tlp: str) -> str:
    if tlp == "TLP:RED":
        return "tlp-red"
    if tlp.startswith("TLP:AMBER"):
        return "tlp-amber"
    return "tlp-green" if tlp == "TLP:GREEN" else ""


def _utc(ts: str | None) -> str:
    return f"{ts[:16]} UTC" if ts else "-"


templates.env.filters["tlp_class"] = _tlp_class
templates.env.filters["utc"] = _utc
templates.env.globals["icons"] = templates.get_template("partials/icons.html").module


def _is_htmx(request: Request) -> bool:
    return request.headers.get("hx-request") == "true"


def _render(
    request: Request, template: str, context: dict[str, Any], status_code: int = 200
) -> HTMLResponse:
    context.setdefault("health", health_snapshot(request.app.state))
    return templates.TemplateResponse(request, template, context, status_code=status_code)


def _redirect(request: Request, url: str) -> Response:
    if _is_htmx(request):
        return Response(status_code=200, headers={"HX-Redirect": url})
    return RedirectResponse(url, status_code=303)


def _problem_message(spec: ProblemSpec) -> dict[str, str]:
    return {"kind": "error", "title": spec.title, "detail": spec.detail}


def _load_job(request: Request, job_id: str) -> dict[str, Any] | None:
    return get_job(request.app.state.db, job_id) if is_uuid(job_id) else None


def _not_found(request: Request, job_id: str) -> HTMLResponse:
    return _render(request, "not_found.html", {"job_id": job_id}, status_code=404)


def pipeline_steps(job: dict[str, Any]) -> list[dict[str, str]]:
    stages = [stage for stage, _ in PIPELINE_STEPS]
    current = stages.index(job["current_stage"]) if job["current_stage"] in stages else -1
    steps = []
    for index, (_, label) in enumerate(PIPELINE_STEPS):
        if job["status"] == "COMPLETED" or index < current:
            state = "done"
        elif index == current:
            state = "failed" if job["status"] in RETRYABLE_STATUSES else "active"
        else:
            state = "pending"
        steps.append({"label": label, "state": state})
    return steps


def _job_context(request: Request, job: dict[str, Any], tab: str) -> dict[str, Any]:
    return {
        "job": job,
        "tab": tab,
        "counts": count_job_children(request.app.state.db, job["id"]),
        "tabs_enabled": job["status"] in TABS_STATUSES,
    }


# --- P1: dashboard + history ------------------------------------------------------------


def _history_context(request: Request, params: Any) -> dict[str, Any]:
    try:
        status, _, offset = parse_job_list_query(params)
    except ValueError:
        status, offset = None, 0
    db = request.app.state.db
    total, jobs = list_jobs(db, status=status, limit=DEFAULT_PAGE_SIZE, offset=offset)
    pages = max(1, -(-total // DEFAULT_PAGE_SIZE))
    if not jobs and offset > 0 and total > 0:
        offset = (pages - 1) * DEFAULT_PAGE_SIZE
        total, jobs = list_jobs(db, status=status, limit=DEFAULT_PAGE_SIZE, offset=offset)
    counts = count_rules_by_type(db, [job["id"] for job in jobs])
    return {
        "jobs": jobs,
        "rule_counts": counts,
        "total": total,
        "status_filter": status or "",
        "statuses": JOB_STATUSES,
        "offset": offset,
        "first": offset + 1 if jobs else 0,
        "last": offset + len(jobs),
        "page": offset // DEFAULT_PAGE_SIZE + 1,
        "pages": pages,
        "prev_offset": max(offset - DEFAULT_PAGE_SIZE, 0) if offset > 0 else None,
        "next_offset": offset + DEFAULT_PAGE_SIZE if offset + DEFAULT_PAGE_SIZE < total else None,
        "retryable": RETRYABLE_STATUSES,
        "active": POLLING_STATUSES,
    }


def _dashboard(
    request: Request, message: dict[str, str] | None = None, status_code: int = 200
) -> HTMLResponse:
    context = {
        "history": _history_context(request, request.query_params),
        "tlp_levels": sorted(TLP_LEVELS),
        "accept_extensions": sorted(SUPPORTED_EXTENSIONS),
        "max_upload_mb": request.app.state.settings.max_upload_bytes // 1_048_576,
        "message": message,
    }
    return _render(request, "dashboard.html", context, status_code)


@router.get("/", response_class=HTMLResponse)
async def dashboard(request: Request) -> HTMLResponse:
    return _dashboard(request)


@router.get("/ui/jobs", response_class=HTMLResponse)
async def history_fragment(request: Request) -> HTMLResponse:
    return _render(request, "partials/history.html",
                   {"history": _history_context(request, request.query_params)})


@router.post("/ui/jobs")
async def create_job_from_ui(request: Request) -> Response:
    outcome = await submit_job(request)
    if isinstance(outcome, ProblemSpec):
        message = _problem_message(outcome)
        if _is_htmx(request):
            return _render(request, "partials/message.html", {"message": message})
        return _dashboard(request, message, outcome.status)
    return _redirect(request, f"/jobs/{outcome['id']}")


@router.post("/ui/jobs/{job_id}/delete", response_class=HTMLResponse)
async def delete_job_from_ui(job_id: str, request: Request) -> Response:
    failure = perform_delete(request.app.state.db, request.app.state.settings, job_id)
    if not _is_htmx(request):
        if failure is not None:
            return _dashboard(request, _problem_message(failure), failure.status)
        return RedirectResponse("/", status_code=303)
    message = (
        _problem_message(failure)
        if failure is not None
        else {"kind": "success", "title": "Trabajo eliminado", "detail": "Volúmenes purgados."}
    )
    return _render(request, "partials/history.html", {
        "history": _history_context(request, request.query_params),
        "message": message,
    })


@router.post("/ui/jobs/{job_id}/retry")
async def retry_job_from_ui(job_id: str, request: Request) -> Response:
    outcome = perform_retry(request.app.state.db, request.app.state.settings, job_id)
    if isinstance(outcome, ProblemSpec):
        message = _problem_message(outcome)
        if _is_htmx(request):
            return _render(request, "partials/message.html", {"message": message})
        return _dashboard(request, message, outcome.status)
    return _redirect(request, f"/jobs/{job_id}")


# --- P2: progress monitor -----------------------------------------------------------------


def _status_context(request: Request, job: dict[str, Any]) -> dict[str, Any]:
    return {
        **_job_context(request, job, "progress"),
        "steps": pipeline_steps(job),
        "polling": job["status"] in POLLING_STATUSES,
        "retryable": job["status"] in RETRYABLE_STATUSES,
    }


@router.get("/jobs/{job_id}", response_class=HTMLResponse)
async def job_page(job_id: str, request: Request) -> HTMLResponse:
    job = _load_job(request, job_id)
    if job is None:
        return _not_found(request, job_id)
    return _render(request, "job_progress.html", _status_context(request, job))


@router.get("/ui/jobs/{job_id}/status", response_class=HTMLResponse)
async def job_status_fragment(job_id: str, request: Request) -> HTMLResponse:
    job = _load_job(request, job_id)
    if job is None:
        return _render(request, "partials/message.html", {"message": {
            "kind": "error", "title": "Trabajo no encontrado",
            "detail": f"No existe el trabajo {job_id}.",
        }})
    return _render(request, "partials/job_status.html", _status_context(request, job))


# --- P3: CTI explorer ---------------------------------------------------------------------


def _evidence_context(request: Request, job_id: str, ttp: dict[str, Any] | None) -> dict[str, Any]:
    rules: list[dict[str, Any]] = []
    if ttp is not None and ttp["linked_rule_ids"]:
        all_rules = list_rules(request.app.state.db, request.app.state.settings, job_id)
        linked = set(ttp["linked_rule_ids"])
        rules = [rule for rule in all_rules if rule["id"] in linked]
    return {"job_id": job_id, "ttp": ttp, "linked_rules": rules}


@router.get("/jobs/{job_id}/cti", response_class=HTMLResponse)
async def cti_page(job_id: str, request: Request) -> HTMLResponse:
    job = _load_job(request, job_id)
    if job is None:
        return _not_found(request, job_id)
    context = _job_context(request, job, "cti")
    if job["status"] in CTI_NOT_READY_STATUSES:
        context["not_ready"] = True
        return _render(request, "job_cti.html", context)
    cti = get_cti_results(request.app.state.db, job_id)
    selected_id = request.query_params.get("ttp")
    ttp = next((t for t in cti["ttps"] if t["id"] == selected_id), None)
    if ttp is None and cti["ttps"]:
        ttp = cti["ttps"][0]
    context.update({"cti": cti, **_evidence_context(request, job_id, ttp)})
    return _render(request, "job_cti.html", context)


@router.get("/ui/jobs/{job_id}/cti/ttps/{ttp_id}", response_class=HTMLResponse)
async def evidence_fragment(job_id: str, ttp_id: str, request: Request) -> HTMLResponse:
    job = _load_job(request, job_id)
    ttp = None
    if job is not None and job["status"] not in CTI_NOT_READY_STATUSES:
        cti = get_cti_results(request.app.state.db, job_id)
        ttp = next((t for t in cti["ttps"] if t["id"] == ttp_id), None)
    return _render(request, "partials/evidence.html", _evidence_context(request, job_id, ttp))


# --- P4: HITL rule studio -----------------------------------------------------------------


def _workspace_context(
    request: Request,
    job: dict[str, Any],
    *,
    rule_type: str | None,
    selected_id: str | None,
    message: dict[str, str] | None = None,
    draft_content: str | None = None,
) -> dict[str, Any]:
    all_rules = list_rules(request.app.state.db, request.app.state.settings, job["id"])
    rules = [r for r in all_rules if rule_type is None or r["rule_type"] == rule_type]
    selected = next((r for r in all_rules if r["id"] == selected_id), None)
    if selected is None and rules:
        selected = rules[0]
    return {
        **_job_context(request, job, "rules"),
        "rules": rules,
        "type_counts": {
            kind: sum(1 for r in all_rules if r["rule_type"] == kind) for kind in ("sigma", "yara")
        },
        "rule_type": rule_type or "",
        "selected": selected,
        "editor_content": draft_content if draft_content is not None
        else (selected["content"] if selected else ""),
        "locked": job["status"] == "EXPORTING",
        "editable": job["status"] in EDITABLE_STATUSES,
        "message": message,
    }


def _rule_type_param(value: Any) -> str | None:
    return value if value in ("sigma", "yara") else None


@router.get("/jobs/{job_id}/rules", response_class=HTMLResponse)
async def rules_page(job_id: str, request: Request) -> HTMLResponse:
    job = _load_job(request, job_id)
    if job is None:
        return _not_found(request, job_id)
    context = _workspace_context(
        request, job,
        rule_type=_rule_type_param(request.query_params.get("type")),
        selected_id=request.query_params.get("rule"),
    )
    return _render(request, "job_rules.html", context)


@router.post("/ui/jobs/{job_id}/rules/{rule_id}", response_class=HTMLResponse)
async def rule_action(job_id: str, rule_id: str, request: Request) -> HTMLResponse:
    job = _load_job(request, job_id)
    if job is None:
        return _not_found(request, job_id)
    form = await request.form(max_files=0, max_fields=10)
    action = str(form.get("action") or "")
    raw_content = form.get("content")
    content = str(raw_content).replace("\r\n", "\n") if isinstance(raw_content, str) else None
    rule_type = _rule_type_param(form.get("type"))

    message: dict[str, str]
    draft: str | None = None
    status_code = 200
    if action not in RULE_ACTIONS:
        message = {"kind": "error", "title": "Acción inválida",
                   "detail": "Use Revalidar, Rechazar o Aprobar."}
        draft, status_code = content, 422
    else:
        outcome = perform_rule_update(
            request.app.state.db, request.app.state.settings, job_id, rule_id,
            content=content, status=RULE_ACTIONS[action],
        )
        if isinstance(outcome, ProblemSpec):
            message, draft, status_code = _problem_message(outcome), content, outcome.status
        else:
            errors = outcome["validation_errors"]
            message = {
                "kind": "warn" if outcome["status"] == "invalid" else "success",
                "title": ACTION_MESSAGES[action],
                "detail": f"Estado: {outcome['status']} ({len(errors)} hallazgo(s)).",
            }
        job = get_job(request.app.state.db, job_id) or job

    context = _workspace_context(request, job, rule_type=rule_type, selected_id=rule_id,
                                 message=message, draft_content=draft)
    if _is_htmx(request):
        return _render(request, "partials/rule_workspace.html", context)
    return _render(request, "job_rules.html", context, status_code)


# --- P5: export center --------------------------------------------------------------------


def _export_context(
    request: Request, job: dict[str, Any], message: dict[str, str] | None = None
) -> dict[str, Any]:
    db = request.app.state.db
    approved = list_rules(db, request.app.state.settings, job["id"], status="approved")
    artifacts = [
        {**export_payload(a), "created_raw": a["created_at"]} for a in list_exports(db, job["id"])
    ]
    enabled = set(health_snapshot(request.app.state).enabled_export_formats)
    return {
        **_job_context(request, job, "exports"),
        "approved_total": len(approved),
        "approved_sigma": sum(1 for r in approved if r["rule_type"] == "sigma"),
        "approved_yara": sum(1 for r in approved if r["rule_type"] == "yara"),
        "formats": [
            {"value": fmt, "label": FORMAT_LABELS[fmt],
             "enabled": fmt in enabled and fmt in MVP_EXPORT_FORMATS}
            for fmt in EXPORT_FORMATS
        ],
        "format_contents": FORMAT_CONTENTS,
        "artifacts": artifacts,
        "can_export": job["status"] in EDITABLE_STATUSES,
        "export_polling": job["status"] == "EXPORTING"
        or any(a["status"] in EXPORT_ACTIVE for a in artifacts),
        "message": message,
    }


@router.get("/jobs/{job_id}/exports", response_class=HTMLResponse)
async def exports_page(job_id: str, request: Request) -> HTMLResponse:
    job = _load_job(request, job_id)
    if job is None:
        return _not_found(request, job_id)
    return _render(request, "job_exports.html", _export_context(request, job))


@router.get("/ui/jobs/{job_id}/exports", response_class=HTMLResponse)
async def export_center_fragment(job_id: str, request: Request) -> HTMLResponse:
    job = _load_job(request, job_id)
    if job is None:
        return _not_found(request, job_id)
    return _render(request, "partials/export_center.html", _export_context(request, job))


@router.post("/ui/jobs/{job_id}/exports", response_class=HTMLResponse)
async def create_export_from_ui(job_id: str, request: Request) -> HTMLResponse:
    job = _load_job(request, job_id)
    if job is None:
        return _not_found(request, job_id)
    form = await request.form(max_files=0, max_fields=10)
    fmt = str(form.get("format") or "")
    status_code = 200
    if form.get("only_approved_rules", "true") != "true":
        message = {"kind": "error", "title": "Solicitud inválida",
                   "detail": "En MVP v1.0 only_approved_rules debe ser true."}
        status_code = 422
    elif fmt not in EXPORT_FORMATS:
        message = {"kind": "error", "title": "Solicitud inválida",
                   "detail": "Seleccione un formato de exportación."}
        status_code = 422
    else:
        outcome = perform_create_export(
            request.app.state.db, request.app.state.settings, job_id, fmt
        )
        if isinstance(outcome, ProblemSpec):
            message, status_code = _problem_message(outcome), outcome.status
        else:
            message = {"kind": "success", "title": "Exportación encolada",
                       "detail": f"{FORMAT_LABELS[fmt]} en cola; la tabla se actualiza sola."}
        job = get_job(request.app.state.db, job_id) or job

    context = _export_context(request, job, message)
    if _is_htmx(request):
        return _render(request, "partials/export_center.html", context)
    return _render(request, "job_exports.html", context, status_code)
