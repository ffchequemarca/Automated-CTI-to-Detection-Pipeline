"""GET /api/v1/health (OpenAPI HealthResponse / HU-02 T-104)."""

from __future__ import annotations

import ipaddress
from typing import Any

from fastapi import APIRouter, Request

from src.web.schemas import HealthResponse

router = APIRouter(tags=["Sistema"])


def _public_bind_address(listen_host: str) -> str:
    """
    Report the externally reachable bind for /health.

    Docker may listen on an unspecified address inside the container while the
    host publish remains loopback-only (RNF-007).
    """
    try:
        if ipaddress.ip_address(listen_host).is_unspecified:
            return "127.0.0.1"
    except ValueError:
        pass
    return listen_host


@router.get("/health", response_model=HealthResponse)
async def get_system_health(request: Request) -> HealthResponse:
    return health_snapshot(request.app.state)


def health_snapshot(state: Any) -> HealthResponse:
    """HealthResponse from app.state; also feeds the UI header (Doc F §1)."""
    settings = state.settings
    db = state.db
    workers = state.workers

    wal_ok = db.is_wal_enabled()
    active = workers.active_workers if workers is not None else 0
    formats = ["md", "json", "zip"]
    if settings.enable_pdf_export:
        formats.extend(["html", "pdf"])

    status: str = "ok" if wal_ok and active > 0 else "degraded"
    # During tests workers may be disabled; WAL alone is enough for "ok" in that case.
    if wal_ok and workers is None:
        status = "ok"
    elif wal_ok and active == 0 and workers is not None:
        status = "degraded"

    return HealthResponse(
        status=status,  # type: ignore[arg-type]
        sqlite_wal=wal_ok,
        active_workers=active,
        bind_address=_public_bind_address(settings.app_host),
        attack_catalog_version=settings.attack_catalog_version,
        llm_provider=settings.llm_provider,
        llm_mode=settings.llm_mode,
        enabled_export_formats=formats,
    )
