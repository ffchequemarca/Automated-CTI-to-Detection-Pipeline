"""Export endpoints: GET/POST /jobs/{jobId}/exports and download (HU-10 T-405)."""

from __future__ import annotations

import json
from typing import Any, get_args

from fastapi import APIRouter, Request, Response
from fastapi.responses import FileResponse, JSONResponse

from src.core.config import Settings
from src.module3_export import EXPORT_EXTENSIONS, EXPORT_MEDIA_TYPES, MVP_EXPORT_FORMATS
from src.persistence.db import Database
from src.persistence.exports import (
    ExportInProgressError,
    ExportNotAllowedError,
    create_export,
    export_file,
    get_export,
    list_exports,
)
from src.persistence.jobs import JobNotFoundError, get_job
from src.web.problems import ProblemSpec, job_not_found, problem
from src.web.routes.jobs import is_uuid, iso_timestamp
from src.web.schemas import ExportArtifact, ExportFormat, ExportRequest, ExportsListResponse

router = APIRouter(tags=["Exportación"])

EXPORT_FORMATS: tuple[str, ...] = get_args(ExportFormat)


def export_payload(artifact: dict[str, Any]) -> dict[str, Any]:
    download = (
        f"/api/v1/jobs/{artifact['job_id']}/exports/{artifact['id']}/download"
        if artifact["status"] == "READY"
        else None
    )
    return ExportArtifact.model_validate(
        {
            "id": artifact["id"],
            "job_id": artifact["job_id"],
            "format": artifact["format"],
            "status": artifact["status"],
            "download_url": download,
            "created_at": iso_timestamp(artifact["created_at"]),
        }
    ).model_dump()


def perform_create_export(
    db: Database, settings: Settings, job_id: str, export_format: str
) -> dict[str, Any] | ProblemSpec:
    """Shared by the API and the export center; returns the ExportArtifact or a problem."""
    if export_format not in MVP_EXPORT_FORMATS and not (
        settings.enable_pdf_export and export_format in ("html", "pdf")
    ):
        reason = (
            "ENABLE_PDF_EXPORT=false en MVP v1.0."
            if export_format in ("html", "pdf") and not settings.enable_pdf_export
            else "Formato no soportado."
        )
        return ProblemSpec(409, "unsupported-format", "Formato de exportación no soportado",
                           f"El formato {export_format} no está disponible: {reason}")
    try:
        artifact = create_export(db, job_id, export_format)
    except JobNotFoundError:
        return ProblemSpec(404, "job-not-found", "Trabajo no encontrado",
                           f"No existe el trabajo {job_id}.")
    except ExportInProgressError:
        return ProblemSpec(409, "export-in-progress", "Exportación en curso",
                           "Ya hay una exportación activa para este trabajo.")
    except ExportNotAllowedError as exc:
        return ProblemSpec(409, "export-not-allowed", "Exportación no permitida",
                           f"Solo se exporta en READY_FOR_REVIEW o COMPLETED "
                           f"(status={exc.job_status}).")
    return export_payload(artifact)


@router.get(
    "/jobs/{job_id}/exports",
    response_model=ExportsListResponse,
    responses={404: {}},
)
async def list_job_exports(job_id: str, request: Request) -> Response:
    instance = f"/api/v1/jobs/{job_id}/exports"
    db = request.app.state.db
    if not is_uuid(job_id) or get_job(db, job_id) is None:
        return job_not_found(job_id, instance)
    body = ExportsListResponse.model_validate(
        {"job_id": job_id, "exports": [export_payload(a) for a in list_exports(db, job_id)]}
    )
    return JSONResponse(content=body.model_dump())


@router.post(
    "/jobs/{job_id}/exports",
    status_code=202,
    response_model=ExportArtifact,
    responses={404: {}, 409: {}, 422: {}},
    openapi_extra={
        "requestBody": {
            "required": True,
            "content": {"application/json": {"schema": ExportRequest.model_json_schema()}},
        }
    },
)
async def create_job_export(job_id: str, request: Request) -> Response:
    instance = f"/api/v1/jobs/{job_id}/exports"
    if not is_uuid(job_id):
        return job_not_found(job_id, instance)
    try:
        body = json.loads(await request.body() or b"null")
    except (json.JSONDecodeError, UnicodeDecodeError):
        body = None
    detail = None
    if not isinstance(body, dict):
        detail = "El cuerpo debe ser un objeto JSON."
    elif body.get("format") not in EXPORT_FORMATS:
        detail = f"format debe ser uno de: {', '.join(EXPORT_FORMATS)}."
    elif not isinstance(body.get("only_approved_rules", True), bool):
        detail = "only_approved_rules debe ser booleano."
    elif body.get("only_approved_rules", True) is False:
        detail = "En MVP v1.0 only_approved_rules debe ser true."
    if detail is not None or not isinstance(body, dict):
        return problem(422, "validation-error", "Solicitud inválida", detail, instance)

    outcome = perform_create_export(
        request.app.state.db, request.app.state.settings, job_id, body["format"]
    )
    if isinstance(outcome, ProblemSpec):
        return outcome.response(instance)
    return JSONResponse(
        status_code=202,
        content=outcome,
        headers={"Location": f"/api/v1/jobs/{job_id}/exports"},
    )


@router.get(
    "/jobs/{job_id}/exports/{export_id}/download",
    response_class=FileResponse,
    responses={404: {}, 409: {}},
)
async def download_job_export(job_id: str, export_id: str, request: Request) -> Response:
    instance = f"/api/v1/jobs/{job_id}/exports/{export_id}/download"
    db = request.app.state.db
    if not is_uuid(job_id) or get_job(db, job_id) is None:
        return job_not_found(job_id, instance)
    artifact = get_export(db, job_id, export_id) if is_uuid(export_id) else None
    if artifact is None:
        return problem(404, "export-not-found", "Exportación no encontrada",
                       f"No existe la exportación {export_id}.", instance)
    if artifact["status"] != "READY":
        return problem(409, "export-not-ready", "Exportación no lista",
                       f"La exportación está en status={artifact['status']}.", instance)
    path = export_file(request.app.state.settings, artifact)
    if path is None:
        return problem(404, "export-not-found", "Archivo de exportación no disponible",
                       "El artefacto ya no existe en el volumen.", instance)
    fmt = artifact["format"]
    return FileResponse(
        path,
        media_type=EXPORT_MEDIA_TYPES[fmt],
        filename=f"reporte-cti-{artifact['id'][:8]}{EXPORT_EXTENSIONS[fmt]}",
    )
