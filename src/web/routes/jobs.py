"""Jobs endpoints: POST/GET /jobs, GET/DELETE /jobs/{jobId}, retry and SSE events."""

from __future__ import annotations

import asyncio
import hashlib
import uuid
from collections.abc import AsyncIterator
from pathlib import PurePath
from typing import Any, get_args

from fastapi import APIRouter, Request, Response
from fastapi.responses import JSONResponse, StreamingResponse
from starlette.datastructures import UploadFile
from starlette.exceptions import HTTPException
from starlette.formparsers import MultiPartException

from src.core.config import Settings
from src.core.logging import get_logger
from src.events import PING_INTERVAL_SEC, TERMINAL_EVENTS, build_event, bus, format_sse
from src.module1_cti.parsers import SUPPORTED_EXTENSIONS
from src.persistence.db import Database
from src.persistence.jobs import (
    JobActiveError,
    JobNotFoundError,
    JobNotRetryableError,
    count_job_children,
    delete_job,
    get_job,
    insert_job,
    list_jobs,
    retry_job,
)
from src.persistence.volumes import purge_job_files, save_upload
from src.web.problems import ProblemSpec, job_not_found, problem
from src.web.schemas import JobDetail, JobListResponse, JobStatus, JobSummary, TlpLevel

logger = get_logger(__name__)

router = APIRouter(tags=["Jobs"])

# TLP levels that require confirm_external_llm=true when llm_mode=external (QA-21).
RESTRICTED_TLP: frozenset[str] = frozenset({"TLP:AMBER", "TLP:AMBER+STRICT", "TLP:RED"})
TLP_LEVELS: frozenset[str] = frozenset(get_args(TlpLevel))
JOB_STATUSES: tuple[str, ...] = get_args(JobStatus)
DEFAULT_PAGE_SIZE = 20
MAX_PAGE_SIZE = 100
RAW_TEXT_FILENAME = "pasted-text.txt"
# Multipart framing allowance on top of MAX_UPLOAD_BYTES for the Content-Length precheck.
MULTIPART_OVERHEAD_BYTES = 1_048_576
UPLOAD_READ_CHUNK = 1_048_576
# Text-only browser forms (raw_text without file) are submitted urlencoded.
FORM_CONTENT_TYPES = ("multipart/form-data", "application/x-www-form-urlencoded")
_TRUE = frozenset({"true", "1", "on", "yes"})
_FALSE = frozenset({"false", "0", "off", "no", ""})

CREATE_JOB_OPENAPI: dict[str, Any] = {
    "requestBody": {
        "required": True,
        "content": {
            "multipart/form-data": {
                "schema": {
                    "type": "object",
                    "properties": {
                        "file": {"type": "string", "format": "binary"},
                        "raw_text": {"type": "string", "minLength": 1},
                        "tlp": {"type": "string", "enum": sorted(TLP_LEVELS)},
                        "confirm_external_llm": {"type": "boolean", "default": False},
                        "llm_provider": {"type": "string"},
                        "llm_model": {"type": "string"},
                        "generate_sigma": {"type": "boolean", "default": True},
                        "generate_yara": {"type": "boolean", "default": True},
                    },
                }
            }
        },
    }
}


class _ValidationProblem(Exception):
    def __init__(self, detail: str) -> None:
        self.detail = detail
        super().__init__(detail)


def iso_timestamp(ts: str | None) -> str:
    """SQLite CURRENT_TIMESTAMP (UTC, 'YYYY-MM-DD HH:MM:SS') -> RFC 3339."""
    if not ts:
        return ""
    return ts.replace(" ", "T") + ("" if ts.endswith("Z") else "Z")


def _job_summary(job: dict[str, Any]) -> dict[str, Any]:
    return JobSummary(
        id=job["id"],
        status=job["status"],
        current_stage=job["current_stage"],
        progress_pct=job["progress_pct"],
        source_filename=job["source_filename"] or "",
        tlp=job["tlp"],
        attempt_count=max(int(job["attempt_count"] or 0), 1),
        created_at=iso_timestamp(job["created_at"]),
        updated_at=iso_timestamp(job["updated_at"]),
    ).model_dump()


def _form_str(form: Any, name: str) -> str | None:
    value = form.get(name)
    if value is None or isinstance(value, UploadFile):
        return None
    return str(value)


def _form_bool(form: Any, name: str, default: bool) -> bool:
    raw = _form_str(form, name)
    if raw is None:
        return default
    lowered = raw.strip().lower()
    if lowered in _TRUE:
        return True
    if lowered in _FALSE:
        return False
    raise _ValidationProblem(f"El campo {name} debe ser booleano.")


async def _read_upload(upload: UploadFile, limit: int) -> bytes | None:
    """Read an upload in chunks; return None as soon as it exceeds ``limit`` bytes."""
    buffer = bytearray()
    while True:
        chunk = await upload.read(UPLOAD_READ_CHUNK)
        if not chunk:
            return bytes(buffer)
        buffer.extend(chunk)
        if len(buffer) > limit:
            return None


def _payload_too_large(limit: int) -> ProblemSpec:
    return ProblemSpec(
        413,
        "payload-too-large",
        "Reporte demasiado grande",
        f"El reporte excede MAX_UPLOAD_BYTES ({limit} bytes).",
    )


def _validation_error(detail: str) -> ProblemSpec:
    return ProblemSpec(422, "validation-error", "Solicitud inválida", detail)


@router.post(
    "/jobs",
    status_code=202,
    response_model=JobSummary,
    responses={
        202: {"description": "Trabajo aceptado y encolado para procesamiento asíncrono."},
        413: {"description": "El reporte excede MAX_UPLOAD_BYTES."},
        422: {"description": "XOR file/raw_text, validación de campos o gate TLP."},
    },
    openapi_extra=CREATE_JOB_OPENAPI,
)
async def create_job(request: Request) -> Response:
    outcome = await submit_job(request)
    if isinstance(outcome, ProblemSpec):
        return outcome.response("/api/v1/jobs")
    return JSONResponse(
        status_code=202,
        content=_job_summary(outcome),
        headers={"Location": f"/api/v1/jobs/{outcome['id']}"},
    )


async def submit_job(request: Request) -> dict[str, Any] | ProblemSpec:
    """Validate the multipart/urlencoded job form and enqueue it (API and UI share this)."""
    settings = request.app.state.settings
    db = request.app.state.db
    limit = settings.max_upload_bytes
    part_limit = limit + MULTIPART_OVERHEAD_BYTES

    content_length = request.headers.get("content-length")
    if content_length and content_length.isdigit() and int(content_length) > part_limit:
        return _payload_too_large(limit)

    content_type = request.headers.get("content-type", "")
    if not content_type.startswith(FORM_CONTENT_TYPES):
        return _validation_error("Se requiere multipart/form-data.")

    try:
        form = await request.form(max_files=1, max_fields=20, max_part_size=part_limit)
    except (HTTPException, MultiPartException):
        return ProblemSpec(
            400,
            "bad-request",
            "Solicitud inválida",
            "No se pudo procesar el cuerpo multipart.",
        )

    try:
        upload = form.get("file")
        if upload is not None and not isinstance(upload, UploadFile):
            raise _ValidationProblem("El campo file debe ser un archivo.")
        file_upload = upload if upload is not None and upload.filename else None
        raw_text = _form_str(form, "raw_text")
        text = raw_text if raw_text is not None and raw_text.strip() else None
        if (file_upload is None) == (text is None):
            raise _ValidationProblem("Debe enviarse exactamente uno de file o raw_text.")

        tlp = (_form_str(form, "tlp") or "TLP:CLEAR").strip()
        if tlp not in TLP_LEVELS:
            raise _ValidationProblem(f"tlp inválido; valores permitidos: {sorted(TLP_LEVELS)}.")
        confirm_external = _form_bool(form, "confirm_external_llm", False)
        generate_sigma = _form_bool(form, "generate_sigma", True)
        generate_yara = _form_bool(form, "generate_yara", True)

        llm_provider = (_form_str(form, "llm_provider") or settings.llm_provider).strip()
        if llm_provider != settings.llm_provider:
            raise _ValidationProblem(
                f"llm_provider no soportado; proveedor configurado: {settings.llm_provider}."
            )
        llm_model = (_form_str(form, "llm_model") or settings.nvidia_model).strip()

        if file_upload is not None:
            source_filename = PurePath(file_upload.filename or "").name[:255]
            ext = PurePath(source_filename).suffix.lower()
            if ext not in SUPPORTED_EXTENSIONS:
                raise _ValidationProblem(
                    f"Formato no soportado; extensiones permitidas: {sorted(SUPPORTED_EXTENSIONS)}."
                )
        else:
            source_filename = RAW_TEXT_FILENAME
            ext = ".txt"
    except _ValidationProblem as exc:
        return _validation_error(exc.detail)

    if tlp in RESTRICTED_TLP and settings.llm_mode == "external" and not confirm_external:
        return ProblemSpec(
            422,
            "tlp-external-llm-blocked",
            "Envío a LLM externo bloqueado por TLP",
            f"Un reporte {tlp} requiere confirm_external_llm=true con llm_mode=external.",
        )

    if file_upload is not None:
        read = await _read_upload(file_upload, limit)
        if read is None:
            return _payload_too_large(limit)
        if not read:
            return _validation_error("El archivo está vacío.")
        data = read
    else:
        data = (text or "").encode("utf-8")
        if len(data) > limit:
            return _payload_too_large(limit)

    job_id = str(uuid.uuid4())
    sha256 = hashlib.sha256(data).hexdigest()
    try:
        path = save_upload(settings, job_id, data, ext)
        job = insert_job(
            db,
            job_id=job_id,
            status="QUEUED",
            current_stage="queue",
            progress_pct=0,
            source_filename=source_filename,
            source_sha256=sha256,
            source_path=str(path),
            tlp=tlp,
            llm_provider=llm_provider,
            llm_model=llm_model,
            attempt_count=1,
            generate_sigma=generate_sigma,
            generate_yara=generate_yara,
        )
    except Exception:
        purge_job_files(settings, job_id)
        raise

    logger.info("Job queued job_id=%s tlp=%s bytes=%d", job_id, tlp, len(data))
    return job


def is_uuid(value: str) -> bool:
    try:
        uuid.UUID(value)
    except ValueError:
        return False
    return True


def parse_job_list_query(params: Any) -> tuple[str | None, int, int]:
    """Validate GET /jobs query (status, limit 1..100, offset >= 0); raises ValueError."""
    status = params.get("status") or None
    if status is not None and status not in JOB_STATUSES:
        raise ValueError(f"status debe ser uno de: {', '.join(JOB_STATUSES)}.")
    try:
        limit = int(params.get("limit", DEFAULT_PAGE_SIZE))
        offset = int(params.get("offset", 0))
    except ValueError:
        raise ValueError("limit y offset deben ser enteros.") from None
    if not 1 <= limit <= MAX_PAGE_SIZE or offset < 0:
        raise ValueError(f"limit debe estar entre 1 y {MAX_PAGE_SIZE} y offset ser >= 0.")
    return status, limit, offset


@router.get("/jobs", response_model=JobListResponse, responses={422: {}})
async def list_jobs_endpoint(request: Request) -> Response:
    try:
        status, limit, offset = parse_job_list_query(request.query_params)
    except ValueError as exc:
        return problem(422, "validation-error", "Parámetro de consulta inválido", str(exc),
                       "/api/v1/jobs")
    total, jobs = list_jobs(request.app.state.db, status=status, limit=limit, offset=offset)
    body = JobListResponse.model_validate(
        {"total": total, "limit": limit, "offset": offset,
         "items": [_job_summary(job) for job in jobs]}
    )
    return JSONResponse(content=body.model_dump())


@router.post(
    "/jobs/{job_id}/retry",
    status_code=202,
    response_model=JobSummary,
    responses={404: {}, 409: {}},
)
async def retry_job_endpoint(job_id: str, request: Request) -> Response:
    outcome = perform_retry(request.app.state.db, request.app.state.settings, job_id)
    if isinstance(outcome, ProblemSpec):
        return outcome.response(f"/api/v1/jobs/{job_id}/retry")
    return JSONResponse(
        status_code=202,
        content=_job_summary(outcome),
        headers={"Location": f"/api/v1/jobs/{job_id}"},
    )


def _job_not_found_spec(job_id: str) -> ProblemSpec:
    return ProblemSpec(404, "job-not-found", "Trabajo no encontrado",
                       f"No existe el trabajo {job_id}.")


def _event_for_job(job: dict[str, Any]) -> dict[str, Any]:
    message = job["error_message"] if job["status"] in ("FAILED", "INTERRUPTED") else None
    return build_event(
        job_id=job["id"],
        status=job["status"],
        stage=job["current_stage"],
        progress_pct=int(job["progress_pct"]),
        message=message,
    )


async def _job_event_stream(db: Database, job_id: str) -> AsyncIterator[str]:
    """Snapshot first, then live transitions. A terminal event closes the stream."""
    queue = bus.subscribe(job_id)
    last: tuple[str, str, int] | None = None
    try:
        job = get_job(db, job_id)
        if job is not None:
            event = _event_for_job(job)
            last = (event["data"]["status"], event["data"]["stage"], event["data"]["progress_pct"])
            yield format_sse(event)
            if event["event"] in TERMINAL_EVENTS:
                return
        while True:
            try:
                event = await asyncio.wait_for(queue.get(), timeout=PING_INTERVAL_SEC)
            except TimeoutError:
                yield ": ping\n\n"
                continue
            key = (event["data"]["status"], event["data"]["stage"], event["data"]["progress_pct"])
            if key == last:
                continue
            last = key
            yield format_sse(event)
            if event["event"] in TERMINAL_EVENTS:
                return
    finally:
        bus.unsubscribe(job_id, queue)


@router.get("/jobs/{job_id}/events", responses={404: {}})
async def stream_job_events(job_id: str, request: Request) -> Response:
    """SSE stream of SseEvent frames for one job (HU-13B)."""
    instance = f"/api/v1/jobs/{job_id}/events"
    if not is_uuid(job_id) or get_job(request.app.state.db, job_id) is None:
        return job_not_found(job_id, instance)
    return StreamingResponse(
        _job_event_stream(request.app.state.db, job_id),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )


def perform_retry(db: Database, settings: Settings, job_id: str) -> dict[str, Any] | ProblemSpec:
    if not is_uuid(job_id):
        return _job_not_found_spec(job_id)
    try:
        return retry_job(db, settings, job_id)
    except JobNotFoundError:
        return _job_not_found_spec(job_id)
    except JobNotRetryableError as exc:
        return ProblemSpec(
            409,
            "job-not-retryable",
            "Trabajo no reintentable",
            f"Solo se reintentan trabajos FAILED o INTERRUPTED (status={exc.status}).",
        )


def perform_delete(db: Database, settings: Settings, job_id: str) -> ProblemSpec | None:
    if not is_uuid(job_id):
        return _job_not_found_spec(job_id)
    try:
        delete_job(db, settings, job_id)
    except JobNotFoundError:
        return _job_not_found_spec(job_id)
    except JobActiveError as exc:
        return ProblemSpec(
            409,
            "job-active",
            "Trabajo en etapa activa",
            f"No se puede eliminar el trabajo mientras status={exc.status}.",
        )
    return None


@router.get("/jobs/{job_id}", response_model=JobDetail, responses={404: {}})
async def get_job_by_id(job_id: str, request: Request) -> Response:
    instance = f"/api/v1/jobs/{job_id}"
    db = request.app.state.db
    job = get_job(db, job_id) if is_uuid(job_id) else None
    if job is None:
        return job_not_found(job_id, instance)
    settings = request.app.state.settings
    detail = JobDetail.model_validate(
        {
            **_job_summary(job),
            "source_sha256": job["source_sha256"] or "",
            "llm_provider": job["llm_provider"] or settings.llm_provider,
            "llm_model": job["llm_model"] or settings.nvidia_model,
            "cache_hit": bool(job["cache_hit"]),
            "error_message": job["error_message"],
            **count_job_children(db, job_id),
        }
    )
    return JSONResponse(content=detail.model_dump())


@router.delete("/jobs/{job_id}", status_code=204, response_class=Response)
async def delete_job_endpoint(job_id: str, request: Request) -> Response:
    failure = perform_delete(request.app.state.db, request.app.state.settings, job_id)
    if failure is not None:
        return failure.response(f"/api/v1/jobs/{job_id}")
    return Response(status_code=204)
