"""RFC 9457 problem+json responses with the project URN namespace (Doc E)."""

from __future__ import annotations

from dataclasses import dataclass

from fastapi.responses import JSONResponse

ERROR_URN_PREFIX = "urn:cti-pipeline:error:"


def problem(
    status: int,
    error: str,
    title: str,
    detail: str | None = None,
    instance: str | None = None,
) -> JSONResponse:
    return JSONResponse(
        status_code=status,
        content={
            "type": f"{ERROR_URN_PREFIX}{error}",
            "title": title,
            "status": status,
            "detail": detail,
            "instance": instance,
        },
        media_type="application/problem+json",
    )


@dataclass(frozen=True)
class ProblemSpec:
    """Outcome of a shared API/UI operation that failed; rendered as JSON or as UI text."""

    status: int
    error: str
    title: str
    detail: str

    def response(self, instance: str) -> JSONResponse:
        return problem(self.status, self.error, self.title, self.detail, instance)


def job_not_found(job_id: str, instance: str) -> JSONResponse:
    return problem(
        404,
        "job-not-found",
        "Trabajo no encontrado",
        f"No existe el trabajo {job_id}.",
        instance,
    )
