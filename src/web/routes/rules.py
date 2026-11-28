"""GET /api/v1/jobs/{jobId}/rules (HU-06/HU-07 T-305)."""

from __future__ import annotations

from typing import get_args

from fastapi import APIRouter, Request, Response
from fastapi.responses import JSONResponse

from src.persistence.jobs import get_job
from src.persistence.rules import list_rules
from src.web.problems import job_not_found, problem
from src.web.routes.jobs import is_uuid, iso_timestamp
from src.web.schemas import RulesListResponse, RuleStatus, RuleType

router = APIRouter(tags=["Reglas"])

FILTERS: dict[str, tuple[str, ...]] = {
    "rule_type": get_args(RuleType),
    "status": get_args(RuleStatus),
}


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
    for rule in rules:
        rule["updated_at"] = iso_timestamp(rule["updated_at"])
    result = RulesListResponse.model_validate({"job_id": job_id, "rules": rules})
    return JSONResponse(content=result.model_dump())
