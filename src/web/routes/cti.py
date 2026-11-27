"""GET /api/v1/jobs/{jobId}/cti (HU-05 T-205)."""

from __future__ import annotations

from fastapi import APIRouter, Request, Response
from fastapi.responses import JSONResponse

from src.persistence.cti import get_cti_results
from src.persistence.jobs import get_job
from src.web.problems import job_not_found, problem
from src.web.routes.jobs import is_uuid
from src.web.schemas import CtiExtractionResult

router = APIRouter(tags=["CTI"])

# Doc E §3: Module 1 results are not available in these states.
CTI_NOT_READY_STATUSES: frozenset[str] = frozenset(
    {"QUEUED", "INGESTING", "EXTRACTING_CTI", "FAILED", "INTERRUPTED"}
)


@router.get(
    "/jobs/{job_id}/cti",
    response_model=CtiExtractionResult,
    responses={404: {}, 409: {}},
)
async def get_job_cti_results(job_id: str, request: Request) -> Response:
    instance = f"/api/v1/jobs/{job_id}/cti"
    db = request.app.state.db
    job = get_job(db, job_id) if is_uuid(job_id) else None
    if job is None:
        return job_not_found(job_id, instance)
    if job["status"] in CTI_NOT_READY_STATUSES:
        return problem(
            409,
            "cti-not-ready",
            "Resultados CTI no disponibles",
            f"El trabajo está en status={job['status']}.",
            instance,
        )
    result = CtiExtractionResult.model_validate(get_cti_results(db, job_id))
    return JSONResponse(content=result.model_dump())
