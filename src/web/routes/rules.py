"""GET /api/v1/jobs/{jobId}/rules (T-305) and PATCH /rules/{ruleId} HITL edits (T-403)."""

from __future__ import annotations

import json
from typing import Any, get_args

from fastapi import APIRouter, Request, Response
from fastapi.responses import JSONResponse

from src.core.config import Settings
from src.module1_cti.attack_catalog import CatalogNotFoundError, load_catalog
from src.module2_rules.lint import rule_findings
from src.persistence.db import Database
from src.persistence.jobs import get_job
from src.persistence.rules import (
    InvalidRuleError,
    RuleEditLockedError,
    RuleNotFoundError,
    list_rules,
    update_rule,
)
from src.web.problems import ProblemSpec, job_not_found, problem
from src.web.routes.jobs import is_uuid, iso_timestamp
from src.web.schemas import (
    DetectionRule,
    RulesListResponse,
    RuleStatus,
    RuleType,
    RuleUpdateRequest,
)

router = APIRouter(tags=["Reglas"])

FILTERS: dict[str, tuple[str, ...]] = {
    "rule_type": get_args(RuleType),
    "status": get_args(RuleStatus),
}
HITL_STATUSES: tuple[str, ...] = ("approved", "rejected", "draft")


def rule_payload(rule: dict[str, Any]) -> dict[str, Any]:
    return DetectionRule.model_validate(
        {**rule, "updated_at": iso_timestamp(rule["updated_at"])}
    ).model_dump()


def perform_rule_update(
    db: Database,
    settings: Settings,
    job_id: str,
    rule_id: str,
    *,
    content: str | None,
    status: str | None,
) -> dict[str, Any] | ProblemSpec:
    """Shared by the API and the HITL editor; returns the DetectionRule or a problem."""
    if get_job(db, job_id) is None:
        return ProblemSpec(404, "job-not-found", "Trabajo no encontrado",
                           f"No existe el trabajo {job_id}.")
    try:
        catalog = load_catalog(settings)
        rule = update_rule(
            db,
            settings,
            job_id,
            rule_id,
            content=content,
            status=status,
            validate=lambda rule_type, text: rule_findings(rule_type, text, catalog),
        )
    except RuleNotFoundError:
        return ProblemSpec(404, "rule-not-found", "Regla no encontrada",
                           f"No existe la regla {rule_id} en el trabajo {job_id}.")
    except RuleEditLockedError as exc:
        if exc.job_status == "EXPORTING":
            return ProblemSpec(409, "job-exporting-locked", "Edición bloqueada por exportación",
                               "El trabajo está en EXPORTING; espere a que termine.")
        return ProblemSpec(409, "rule-edit-not-allowed", "Edición de reglas no disponible",
                           f"El trabajo está en status={exc.job_status}.")
    except InvalidRuleError as exc:
        return ProblemSpec(422, "invalid-rule-syntax", "La regla no puede aprobarse",
                           "; ".join(exc.errors))
    except CatalogNotFoundError as exc:
        return ProblemSpec(503, "catalog-unavailable", "Catálogo ATT&CK no disponible", str(exc))
    return rule_payload(rule)


@router.get(
    "/jobs/{job_id}/rules",
    response_model=RulesListResponse,
    responses={404: {}, 422: {}},
)
async def list_job_rules(job_id: str, request: Request) -> Response:
    instance = f"/api/v1/jobs/{job_id}/rules"
    filters: dict[str, str | None] = {}
    for name, allowed in FILTERS.items():
        value = request.query_params.get(name)
        if value is not None and value not in allowed:
            return problem(
                422,
                "validation-error",
                "Parámetro de consulta inválido",
                f"{name} debe ser uno de: {', '.join(allowed)}.",
                instance,
            )
        filters[name] = value

    db = request.app.state.db
    job = get_job(db, job_id) if is_uuid(job_id) else None
    if job is None:
        return job_not_found(job_id, instance)

    rules = list_rules(
        db,
        request.app.state.settings,
        job_id,
        rule_type=filters["rule_type"],
        status=filters["status"],
    )
    result = RulesListResponse.model_validate(
        {"job_id": job_id, "rules": [rule_payload(rule) for rule in rules]}
    )
    return JSONResponse(content=result.model_dump())


@router.patch(
    "/jobs/{job_id}/rules/{rule_id}",
    response_model=DetectionRule,
    responses={404: {}, 409: {}, 422: {}},
    openapi_extra={
        "requestBody": {
            "required": True,
            "content": {"application/json": {"schema": RuleUpdateRequest.model_json_schema()}},
        }
    },
)
async def update_job_rule(job_id: str, rule_id: str, request: Request) -> Response:
    instance = f"/api/v1/jobs/{job_id}/rules/{rule_id}"
    if not is_uuid(job_id):
        return job_not_found(job_id, instance)

    try:
        body = json.loads(await request.body() or b"null")
    except (json.JSONDecodeError, UnicodeDecodeError):
        body = None
    content = body.get("content") if isinstance(body, dict) else None
    status = body.get("status") if isinstance(body, dict) else None
    detail = None
    if not isinstance(body, dict):
        detail = "El cuerpo debe ser un objeto JSON."
    elif content is not None and not isinstance(content, str):
        detail = "content debe ser texto."
    elif status is not None and status not in HITL_STATUSES:
        detail = f"status debe ser uno de: {', '.join(HITL_STATUSES)}."
    elif content is None and status is None:
        detail = "Envíe content, status o ambos."
    if detail is not None:
        return problem(422, "validation-error", "Solicitud inválida", detail, instance)

    outcome = perform_rule_update(
        request.app.state.db,
        request.app.state.settings,
        job_id,
        rule_id,
        content=content,
        status=status,
    )
    if isinstance(outcome, ProblemSpec):
        return outcome.response(instance)
    return JSONResponse(content=outcome)
