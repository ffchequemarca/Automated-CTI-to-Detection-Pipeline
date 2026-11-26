"""DELETE /api/v1/jobs/{jobId} (RF-017 / HU-03 T-107)."""

from __future__ import annotations

from fastapi import APIRouter, Request, Response
from fastapi.responses import JSONResponse

from src.persistence.jobs import JobActiveError, JobNotFoundError, delete_job

router = APIRouter(tags=["Jobs"])


@router.delete("/jobs/{job_id}", status_code=204, response_class=Response)
async def delete_job_endpoint(job_id: str, request: Request) -> Response:
    settings = request.app.state.settings
    db = request.app.state.db
    try:
        delete_job(db, settings, job_id)
    except JobNotFoundError:
        return JSONResponse(
            status_code=404,
            content={
                "type": "urn:cti-pipeline:error:job-not-found",
                "title": "Trabajo no encontrado",
                "status": 404,
                "detail": f"No existe el trabajo {job_id}.",
                "instance": f"/api/v1/jobs/{job_id}",
            },
            media_type="application/problem+json",
        )
    except JobActiveError as exc:
        return JSONResponse(
            status_code=409,
            content={
                "type": "urn:cti-pipeline:error:job-active",
                "title": "Trabajo en etapa activa",
                "status": 409,
                "detail": (
                    f"No se puede eliminar el trabajo mientras status={exc.status}."
                ),
                "instance": f"/api/v1/jobs/{job_id}",
            },
            media_type="application/problem+json",
        )
    return Response(status_code=204)
